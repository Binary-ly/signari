#!/usr/bin/env bash
# Only for a fresh, disposable Ubuntu 24.04 VM. The driver creates its
# own PID, mount and network namespaces. No existing directory is used.
set -Eeuo pipefail
umask 077
[[ $EUID == 0 && "${SIGNARI_SSSD_TEST:-}" == 1 && "${1:-}" = /* && -x "$1" ]]
systemd-detect-virt --vm --quiet
[[ ! -e /etc/sssd/sssd.conf && -z "$(ls -A /etc/sssd/conf.d)" ]]
if [[ $$ != 1 ]]; then
  ! pgrep -x sssd >/dev/null || exit 1
  exec unshare --mount --net --pid --fork --kill-child --mount-proc \
    --propagation private /bin/bash "$0" "$1"
fi
ip link set lo up
[[ "$(ip -o link show | awk -F': ' '{print $2}')" == lo ]]
export PATH="/usr/lib/postgresql/16/bin:/usr/sbin:/usr/bin:/sbin:/bin" LC_ALL=C.UTF-8
export GOMAXPROCS=2 GOMEMLIMIT=320MiB
engine=$1
dpkg-query -W sssd-common sssd-ldap libnss-sss postgresql-16 libc-bin
grep -Eq '^passwd:.*[[:space:]]sss([[:space:]]|$)' /etc/nsswitch.conf
grep -Eq '^group:.*[[:space:]]sss([[:space:]]|$)' /etc/nsswitch.conf

# Namespace-private cache, sockets, logs, credentials and database.
mount -t tmpfs -o size=256m,mode=755 tmpfs /var/lib/sss
for sub in db secrets pipes/private mc pubconf/krb5.include.d gpo_cache; do
  mkdir -p "/var/lib/sss/$sub"
done
chmod 755 /var/lib/sss/{pipes,mc,pubconf}
mount -t tmpfs -o size=16m,mode=700 tmpfs /var/log/sssd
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
  for pid in "${sssd_pid:-}" "${engine_pid:-}"; do
    [[ -n "$pid" ]] || continue
    kill "$pid" 2>/dev/null
    wait "$pid" 2>/dev/null
  done
  if [[ -e "$work/db/postmaster.pid" ]]; then
    as_pg pg_ctl -D "$work/db" -m fast -w stop >/dev/null || result=1
  fi
  if pgrep -x 'sssd|signari|postgres' >/dev/null; then result=1; else echo 'Test services stopped'; fi
  exit "$result"
}
trap cleanup EXIT
trap 'echo "SSSD check failed at line $LINENO" >&2' ERR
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
cli instance create -issuer https://127.0.0.1:9443 -name "Directory test"
org=$(query "INSERT INTO core.organizations(instance_id,slug,display_name)
  SELECT id,'office','Office' FROM core.instances RETURNING id")
[[ "$org" =~ ^[a-f0-9-]{36}$ ]]
reader_pw=$(openssl rand -hex 24)
cli user create -org "$org" -email reader@example.test -password "$reader_pw"
for user in sgada sgben; do
  cli user create -org "$org" -email "$user@example.test" -password "$(openssl rand -hex 24)"
done
query "UPDATE core.users SET username=split_part(email,'@',1), display_name=split_part(email,'@',1) WHERE org_id='$org';
  UPDATE core.users SET posix_uid=42041 WHERE org_id='$org' AND username='sgben'"
for group in directory-readers sgstaff; do cli group create -org "$org" -group "$group"; done
member() { cli group member -org "$org" -email-member "$1@example.test" -group "$2" "${@:3}"; }
member reader directory-readers
member sgada sgstaff
member sgben sgstaff
ada=$(query "SELECT posix_uid FROM core.users WHERE org_id='$org' AND username='sgada'")
staff=$(query "SELECT posix_gid FROM core.groups WHERE org_id='$org' AND name='sgstaff'")
[[ "$ada" -ge 2000000000 && "$staff" -ge 2000000000 ]]
openssl req -x509 -nodes -newkey ec -pkeyopt ec_paramgen_curve:P-256 -days 1 \
  -subj /CN=DirectoryTestCA -addext basicConstraints=critical,CA:TRUE -out ca.pem -keyout ca.key 2>/dev/null
openssl req -new -nodes -newkey ec -pkeyopt ec_paramgen_curve:P-256 -subj /CN=localhost \
  -out leaf.csr -keyout leaf.key 2>/dev/null
printf 'subjectAltName=IP:127.0.0.1,DNS:localhost\nextendedKeyUsage=serverAuth\n' >ext
openssl x509 -req -in leaf.csr -days 1 -extfile ext -CA ca.pem -CAkey ca.key -set_serial 2 -out leaf.pem 2>/dev/null
chmod 644 ca.pem leaf.pem
chown nobody leaf.key
export SIGNARI_LDAP_ORG_ID="$org" SIGNARI_LDAP_ADDR=127.0.0.1:1636
export SIGNARI_LDAP_BASE_DN=dc=example,dc=com SIGNARI_LDAP_SEARCH_GROUP=directory-readers
export SIGNARI_LDAP_POSIX=1 SIGNARI_LDAP_POSIX_HOME='/home/{username}' SIGNARI_LDAP_POSIX_SHELL=/bin/bash

# A separate team's imported GID matches Ben's UID, but he is not a member.
# Other doctor findings on this minimal fixture are unrelated.
diagnose() {
  local rc=0
  as_engine "$engine" doctor -json >diagnosis.json 2>diagnosis.log || rc=$?
  python3 - "$1" "$rc" <<'PY'
import json, sys
with open("diagnosis.json", encoding="utf-8") as fd:
    report = json.load(fd)
assert "POSIX numbers" in report["checked"]
items = [f for f in report["findings"] if f["area"] == "POSIX numbers"]
if sys.argv[1] == "collision":
    assert sys.argv[2] == "1" and len(items) == 1
    assert items[0]["severity"] == "critical" and "42041" in items[0]["summary"]
else:
    assert not items
PY
}
cli group create -org "$org" -group sgarchive
member reader sgarchive
query "UPDATE core.groups SET posix_gid=42041 WHERE org_id='$org' AND name='sgarchive'"
diagnose collision

setpriv --reuid=nobody --regid=nogroup --clear-groups "$engine" serve \
  -addr 127.0.0.1:9443 -tls-cert "$work/leaf.pem" -tls-key "$work/leaf.key" >engine.log 2>&1 &
engine_pid=$!
ready() { curl --cacert ca.pem --max-time 2 -fs https://127.0.0.1:9443/readyz >/dev/null; }
for _ in {1..50}; do if ready; then break; fi; sleep .2; done
ready
echo 'Signari ready with verified TLS and a local database'
cat >sssd.conf <<CONF
[sssd]
services = nss
domains = signari
[nss]
memcache_timeout = 0
entry_negative_timeout = 1
[domain/signari]
id_provider = ldap
auth_provider = none
access_provider = deny
cache_credentials = false
entry_cache_timeout = 3
ldap_uri = ldaps://127.0.0.1:1636
ldap_tls_cacert = $work/ca.pem
ldap_tls_reqcert = demand
ldap_search_base = dc=example,dc=com
ldap_schema = rfc2307
auto_private_groups = hybrid
ldap_default_bind_dn = uid=reader,dc=example,dc=com
ldap_default_authtok = $reader_pw
CONF
printf %s "$reader_pw" >reader.secret
unset reader_pw
sssd -i --logger=stderr -c "$work/sssd.conf" >sssd.log 2>&1 &
sssd_pid=$!
for _ in {1..50}; do
  kill -0 "$sssd_pid"
  if [[ -S /var/lib/sss/pipes/nss ]]; then break; fi
  sleep .2
done
[[ -S /var/lib/sss/pipes/nss ]]
expect() {
  local wanted=$1 got
  shift
  got=$(timeout 10 "$@") || { echo "Failed lookup: $*" >&2; return 1; }
  [[ "$got" = "$wanted" ]] || { echo "Unexpected answer to $*: $got" >&2; return 1; }
}
absent() {
  local rc=0
  timeout 10 getent "$@" >missing || rc=$?
  [[ "$rc" == 2 && ! -s missing ]] || { echo "Expected absent entry: $* (exit $rc)" >&2; return 1; }
}
expect "sgada:*:$ada:$ada:sgada:/home/sgada:/bin/bash" getent passwd sgada
absent passwd sgben
absent passwd 42041
expect 'sgarchive:*:42041:reader' getent group sgarchive
read_entry() {
  LDAPTLS_CACERT="$work/ca.pem" LDAPTLS_REQCERT=demand \
    timeout 10 ldapsearch -x -LLL -H ldaps://127.0.0.1:1636 \
    -D uid=reader,dc=example,dc=com -y reader.secret \
    -b uid=sgben,dc=example,dc=com -s base '(objectClass=person)' uid uidNumber gidNumber objectClass
}
read_entry >before
grep -q '^uid: sgben$' before
if grep -Eiq '^(uidNumber:|gidNumber:|objectClass: posixAccount)' before; then exit 1; fi
query "UPDATE core.groups SET posix_gid=42042 WHERE org_id='$org' AND name='sgarchive'"
diagnose distinct
read_entry >after
grep -q '^uidNumber: 42041$' after
echo 'Doctor and LDAP checked before and after correction of a shared number'
sleep 5
expect 'sgben:*:42041:42041:sgben:/home/sgben:/bin/bash' getent passwd 42041
expect "$ada" id -u sgada
expect "$ada" id -g sgada
expect sgada id -gn sgada
expect sgben id -gn sgben
absent passwd sgunlisted
echo 'Names, allocated and imported numbers, home, shell, private groups and missing account passed'
for key in sgstaff "$staff"; do
  members=$(timeout 10 getent group "$key")
  [[ "$members" == "sgstaff:*:$staff:sgada,sgben" || "$members" == "sgstaff:*:$staff:sgben,sgada" ]]
done
expect "$ada $staff" id -G sgada
echo 'Group by name, number and user passed'
member sgada sgstaff -remove
sleep 5
expect "$ada" id -G sgada
expect "sgstaff:*:$staff:sgben" getent group sgstaff
echo 'Membership removal visible after cache refresh'
member sgada sgstaff
sleep 5
expect "$ada $staff" id -G sgada
query "UPDATE core.users SET status='deactivated' WHERE org_id='$org' AND username='sgada'"
sleep 5
absent passwd sgada
absent passwd "$ada"
expect "sgstaff:*:$staff:sgben" getent group sgstaff
expect 42041 id -u sgben
echo 'Restored membership, suspended account and unaffected peer passed'
