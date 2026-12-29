#!/usr/bin/env bash
# Run as root only on a disposable Ubuntu 24.04 guest with no live SP.
# Use fresh credentials, a private database and loopback for every run.
set -Eeuo pipefail
umask 077
[[ $EUID == 0 && "${SIGNARI_SHIB_TEST:-}" == 1 && "${1:-}" = /* && -x "$1" ]]
systemd-detect-virt --vm --quiet
script=$(readlink -f "$0")
if [[ $$ != 1 ]]; then
  ! pgrep -x 'shibd|apache2' >/dev/null || exit 1
  for mode in metadata ecp logout; do
    echo "Running $mode check"
    unshare --mount --net --pid --fork --kill-child --mount-proc \
      --propagation private /bin/bash "$script" "$1" "$mode"
  done
  exit 0
fi
mode=$2
ip link set lo up
[[ "$(ip -o link show | awk -F': ' '{print $2}')" == lo ]]
export PATH="/usr/lib/postgresql/16/bin:/usr/sbin:/usr/bin:/sbin:/bin" LC_ALL=C.UTF-8
export GOMAXPROCS=2 GOMEMLIMIT=320MiB
engine=$1
dpkg-query -W apache2 libapache2-mod-shib shibboleth-sp-utils postgresql-16
mount -t tmpfs -o size=16m,mode=755 tmpfs /var/log/shibboleth
mount -t tmpfs -o size=16m,mode=755 tmpfs /var/cache/shibboleth
mount -t tmpfs -o size=256m,mode=1777 tmpfs /tmp
mount -t tmpfs -o size=16m,mode=755 tmpfs /run
cd /tmp
work=$(mktemp -d)
chmod 711 "$work"
cd "$work"
as_pg() { setpriv --reuid=postgres --regid=postgres --clear-groups "$@"; }
as_engine() { setpriv --reuid=nobody --regid=nogroup --clear-groups "$@"; }
cleanup() {
  local result=$? pid
  trap - ERR
  set +e
  for pid in "${apache_pid:-}" "${shib_pid:-}" "${engine_pid:-}"; do
    [[ -n "$pid" ]] || continue
    kill "$pid" 2>/dev/null
    wait "$pid" 2>/dev/null
  done
  if [[ -e "$work/db/postmaster.pid" ]]; then
    as_pg pg_ctl -D "$work/db" -m fast -w stop >/dev/null || result=1
  fi
  if pgrep -x 'apache2|shibd|signari|candidate|checked|postgres' >/dev/null; then
    result=1
  else
    echo 'Test services stopped'
  fi
  if [[ $result != 0 ]] && grep -q 'rsa-sha1, which is refused' engine.log 2>/dev/null; then
    echo 'Signari refused RSA-SHA1' >&2
  fi
  exit "$result"
}
trap cleanup EXIT
trap 'echo "Shibboleth check failed at line $LINENO" >&2' ERR
install -d -o postgres -g postgres -m 700 db
install -d -o postgres -g postgres -m 711 sockets
as_pg initdb -D "$work/db" --no-sync --auth-local=peer --auth-host=reject --locale=C -E UTF8 >/dev/null
printf 'local all postgres peer\nlocal all signari_engine peer map=engine\n' >db/pg_hba.conf
printf 'engine nobody signari_engine\n' >db/pg_ident.conf
as_pg pg_ctl -D "$work/db" -l "$work/db/server.log" -o "-k $work/sockets -c listen_addresses='' -c shared_buffers=32MB -c max_parallel_workers=0" -w start >/dev/null
db="postgres://postgres@/postgres?host=$work/sockets"
as_pg env SIGNARI_DSN="$db" "$engine" migrate bootstrap >/dev/null
export SIGNARI_DSN="postgres://signari_engine@/postgres?host=$work/sockets"
export SIGNARI_ROOT_KEY_FILE="$work/root.key"
openssl rand -base64 32 >root.key
chown nobody root.key
cli() { as_engine "$engine" "$@" >/dev/null; }
query() { as_pg psql -X -qAt -v ON_ERROR_STOP=1 "$db" -c "SET ROLE signari_maintenance; $1"; }
cli migrate up
cli instance create -issuer https://127.0.0.1:9443 -name "Federation test"
org=$(query "INSERT INTO core.organizations(instance_id,slug,display_name)
  SELECT id,'office','Office' FROM core.instances RETURNING id")
[[ "$org" =~ ^[a-f0-9-]{36}$ ]]

openssl rand -hex 28 >password
cli user create -org "$org" -email alex@example.test -password "$(cat password)"
user_id=$(query "SELECT id FROM core.users WHERE org_id='$org' AND email='alex@example.test'")
[[ "$user_id" =~ ^[a-f0-9-]{36}$ ]]
if [[ "$mode" != logout ]]; then
  as_engine "$engine" admin-token create -org "$org" -name 'End test session' -scopes users:write \
    -expires-in 5m | awk 'NR==2 {print $1}' >admin.token
  test -s admin.token
fi
idp=https://127.0.0.1:9443
sp=https://127.0.0.2:8443
openssl req -x509 -nodes -newkey rsa:2048 -days 1 -subj /CN=TestCA \
  -addext basicConstraints=critical,CA:TRUE -out ca.pem -keyout ca.key 2>/dev/null
for pair in idp:127.0.0.1 sp:127.0.0.2; do
  role=${pair%:*}
  ip=${pair#*:}
  openssl req -nodes -newkey rsa:2048 -subj "/CN=$ip" -out leaf.csr -keyout "$role.key" 2>/dev/null
  printf 'subjectAltName=IP:%s\nextendedKeyUsage=serverAuth\n' "$ip" >ext
  openssl x509 -req -in leaf.csr -days 1 -extfile ext -CA ca.pem -CAkey ca.key -CAcreateserial \
    -out "$role.pem" 2>/dev/null
done
chmod 644 ca.pem idp.pem sp.pem
chown nobody idp.key
export SIGNARI_CA_BUNDLE="$work/ca.pem" SIGNARI_OUTBOUND_ALLOW_PRIVATE=127.0.0.2
setpriv --reuid=nobody --regid=nogroup --clear-groups "$engine" serve \
  -addr 127.0.0.1:9443 -admin-addr 127.0.0.1:9444 -tls-cert "$work/idp.pem" \
  -tls-key "$work/idp.key" >engine.log 2>&1 &
engine_pid=$!
get() { curl --noproxy '*' --cacert ca.pem --max-time 3 -fs "$1"; }
for _ in {1..60}; do if get "$idp/readyz" >/dev/null; then break; fi; sleep .2; done
get "$idp/readyz" >/dev/null
get "$idp/saml/metadata" >idp.xml

# Shibboleth can pin the artifact endpoint's TLS certificate through
# metadata. Add only this lab's pin to the test copy. Leaving its use
# unspecified would also advertise an encryption key for logout.
# Keep the role extensions and Signari signing certificate intact.
python3 -I - <<'PY'
from pathlib import Path
import base64
import ssl

xml = Path("idp.xml").read_text()
tls = ssl.PEM_cert_to_DER_cert(Path("idp.pem").read_text())
anchor = "<md:ArtifactResolutionService "
assert xml.count(anchor) == 1 and "ds:X509Certificate" in xml
key = ("<md:KeyDescriptor use='signing'><ds:KeyInfo><ds:X509Data><ds:X509Certificate>"
       + base64.b64encode(tls).decode()
       + "</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>")
Path("pinned.xml").write_text(xml.replace(anchor, key + anchor))
PY
openssl req -x509 -nodes -newkey rsa:3072 -days 1 -subj /CN=TestServiceProvider \
  -out signing.pem -keyout signing.key 2>/dev/null
# Browser requests should pick up the IdP's choices from its metadata.
# The enhanced client chooses its own IdP. Its request needs explicit methods.
methods=
if [[ "$mode" = ecp ]]; then
  methods='signingAlg="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"
      digestAlg="http://www.w3.org/2001/04/xmlenc#sha256"'
fi
cat >shibboleth2.xml <<XML
<SPConfig xmlns="urn:mace:shibboleth:3.0:native:sp:config"
          clockSkew="60">
  <ApplicationDefaults entityID="$sp/shibboleth" signing="true" $methods>
    <Sessions lifetime="300" timeout="180" checkAddress="true"
              handlerSSL="true" cookieProps="https" redirectLimit="exact">
      <SSO entityID="$idp/saml" acsIndex="3" ECP="true"
           outgoingBindings="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Artifact">SAML2</SSO>
      <Logout asynchronous="false"
              outgoingBindings="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Artifact">SAML2</Logout>
      <Handler type="MetadataGenerator" Location="/Metadata" signing="false"/>
    </Sessions>
    <MetadataProvider type="XML" validate="true" path="$work/pinned.xml"/>
    <CredentialResolver type="File" key="$work/signing.key" certificate="$work/signing.pem"/>
  </ApplicationDefaults>
  <SecurityPolicyProvider type="XML" validate="true" path="security-policy.xml"/>
  <ProtocolProvider type="XML" validate="true" path="protocols.xml"/>
</SPConfig>
XML

chmod 644 shibboleth2.xml signing.pem pinned.xml
chown _shibd signing.key /var/log/shibboleth /var/cache/shibboleth
install -d -o _shibd -g _shibd -m 755 /run/shibboleth
mount --bind "$work/shibboleth2.xml" /etc/shibboleth/shibboleth2.xml
setpriv --reuid=_shibd --regid=_shibd --clear-groups shibd -t >config.log 2>&1
setpriv --reuid=_shibd --regid=_shibd --clear-groups shibd -F >daemon.log 2>&1 &
shib_pid=$!
for _ in {1..50}; do
  kill -0 "$shib_pid"
  if [[ -S /run/shibboleth/shibd.sock ]]; then break; fi
  sleep .1
done
[[ -S /run/shibboleth/shibd.sock ]]
mkdir -m755 www
printf 'private-ok\n' >www/private.txt
chmod 644 www/private.txt
cat >httpd.conf <<CONF
ServerRoot "/etc/apache2"
PidFile "$work/apache.pid"
ServerName 127.0.0.2:8443
Listen 127.0.0.2:8443
User www-data
Group www-data
Include mods-available/mpm_event.load
Include mods-available/authn_core.load
Include mods-available/authz_core.load
Include mods-available/ssl.load
Include mods-available/shib.load
ErrorLog "$work/apache-error.log"
CustomLog "$work/access.log" "%m %U %>s"
DocumentRoot "$work/www"
SSLEngine on
SSLCertificateFile "$work/sp.pem"
SSLCertificateKeyFile "$work/sp.key"
Include conf-available/shib.conf
<Location /private.txt>
  AuthType shibboleth
  ShibRequestSetting requireSession 1
  Require shib-session
</Location>
CONF
apache2 -f "$work/httpd.conf" -DFOREGROUND >apache.log 2>&1 &
apache_pid=$!
metadata="$sp/Shibboleth.sso/Metadata"
for _ in {1..40}; do
  kill -0 "$apache_pid"
  if get "$metadata" >sp.xml; then break; fi
  sleep .2
done
grep -q "$sp/Shibboleth.sso/SLO/SOAP" sp.xml
grep -q "$sp/Shibboleth.sso/Artifact/SOAP" sp.xml
chmod 644 sp.xml
if [[ "$mode" == logout ]]; then
  # Metadata import chooses a redirect or POST address for front-channel
  # logout. Register artifact logout explicitly for this separate case.
  cli saml add-sp -org "$org" -name Portal -entity-id "$sp/shibboleth" \
    -acs "$sp/Shibboleth.sso/SAML2/POST" -artifact-acs "$sp/Shibboleth.sso/SAML2/Artifact" \
    -artifact-resolution "1=$sp/Shibboleth.sso/Artifact/SOAP" \
    -slo "$sp/Shibboleth.sso/SLO/Artifact" -slo-binding HTTP-Artifact \
    -sp-cert "$work/signing.pem" -want-signed-requests
else
  cli saml add-sp -org "$org" -name Portal -entity-id "$sp/shibboleth" \
    -metadata "$work/sp.xml" -metadata-unsigned -want-signed-requests
  [[ "$(query "SELECT url FROM core.saml_slo_urls WHERE binding='SOAP'")" == "$sp/Shibboleth.sso/SLO/SOAP" ]]
  echo 'SP metadata imported, including the SOAP sign-out endpoint'
fi

# A fresh cookie jar follows each redirect and submits the Signari form.
python3 -I "$(dirname "$script")/shibboleth.py" "$user_id" "$idp" "$sp" "$mode"

grep -q 'replay detected of artifact' /var/log/shibboleth/shibd.log
grep -q 'the artifact has been brought here before' engine.log
if [[ "$mode" == logout ]]; then
  [[ "$(query "SELECT count(*) FROM core.audit_events WHERE subject_id='$user_id' AND event_type='saml.logout_completed'")" == 1 ]]
  [[ "$(grep -c '^POST /Shibboleth.sso/Artifact/SOAP 200$' access.log)" == 3 ]]
  echo 'Three request artifacts fetched, one completed sign-out audited'
  exit 0
fi
for _ in {1..50}; do
  delivered=$(query "SELECT count(*) FROM core.outbox WHERE topic='saml_logout' AND delivered_at IS NOT NULL AND last_error IS NULL")
  if [[ $delivered == 1 ]]; then break; fi
  sleep .1
done
[[ $delivered == 1 ]]
[[ "$(query "SELECT count(*) FROM core.outbox WHERE topic='saml_logout'")" == 1 ]]
[[ "$(grep -c '^POST /Shibboleth.sso/Artifact/SOAP 200$' access.log)" == 2 ]]
echo 'Two unique request artifacts fetched, one logout delivered'
