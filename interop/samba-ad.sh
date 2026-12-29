#!/usr/bin/env bash
# Disposable Debian 13 guest only. See the Samba AD record in release/evidence.
# The domain is synthetic. Destroy the guest after the run, even on failure.
set -euo pipefail
umask 077
[[ "${SIGNARI_SAMBA_TEST:-}" == 1 ]] || { echo "Disposable Samba AD server required" >&2; exit 1; }
[[ "$EUID" == 0 && -x "${1:-}" && "$1" = /* ]]
engine=$1
root=/var/lib/signari-ad
cfg=$root/domain/etc/smb.conf
test -f "$root/reader" && test -f "$root/ca.pem"
grep -Eq '^[[:space:]]*realm = SIGNARI\.TEST$' "$cfg"
grep -Eq '^[[:space:]]*interfaces = lo$' "$cfg"
grep -Eq '^[[:space:]]*bind interfaces only = Yes$' "$cfg"
test "$(getent ahostsv4 dc.signari.test | awk 'NR==1{print $1}')" = 127.0.0.1
export PATH="/usr/lib/postgresql/17/bin:$PATH"
unset SIGNARI_ADMIN_URL SIGNARI_ADMIN_TOKEN SIGNARI_DSN SIGNARI_ROOT_KEY SIGNARI_ROOT_KEY_FILE
unset PGDATABASE PGHOST PGHOSTADDR PGPASSWORD PGUSER PGPORT PGSERVICE PGSERVICEFILE PGOPTIONS
export LC_ALL=C.UTF-8
samba -V
postgres --version
cd /tmp
work=$(mktemp -d)
pg=$(mktemp -d)
chown postgres "$pg"
as_pg() { runuser -u postgres -- "$@"; }
cleanup() {
  if [[ -f "$pg/data/postmaster.pid" ]]; then
    as_pg pg_ctl -D "$pg/data" -m fast -w stop >/dev/null || return 1
  fi
  rm -rf -- "$work" "$pg"
}
trap cleanup EXIT
trap 'echo "Samba AD check failed at line $LINENO" >&2' ERR
as_pg initdb --no-sync -D "$pg/data" --auth-local=trust --auth-host=reject --locale=C -E UTF8 >/dev/null
as_pg pg_ctl -D "$pg/data" -l "$pg/log" -o "-c listen_addresses='' -k $pg" -w start >/dev/null
db="postgres://postgres@/postgres?host=$pg"
SIGNARI_DSN="$db" "$engine" migrate bootstrap >/dev/null
export SIGNARI_DSN="postgres://signari_engine@/postgres?host=$pg"
export SIGNARI_ROOT_KEY_FILE="$work/root.key"
openssl rand -base64 32 > "$SIGNARI_ROOT_KEY_FILE"
cli() { "$engine" "$@" >/dev/null; }
cli migrate up
cli instance create -issuer https://id.signari.test -name "Samba AD test"
query() { psql -X -qAt -v ON_ERROR_STOP=1 "$db" -c "SET ROLE signari_maintenance; $1"; }
org=$(query "INSERT INTO core.organizations (instance_id,slug,display_name)
  SELECT id,'staff','Staff' FROM core.instances RETURNING id")
[[ "$org" =~ ^[a-f0-9-]{36}$ ]]

# The bind account is outside the search base. Signari never uses the
# provisioning credentials. Use a fresh subtree on every invocation.
ad() { samba-tool "$@" -s "$cfg" >/dev/null; }
prefix="sg$(openssl rand -hex 3)"
suffix=DC=signari,DC=test
base="OU=$prefix,$suffix"
reader="CN=sgreader,CN=Users,$suffix"
ad ou create "$base"
ad ou create "OU=Moved,$base"
for n in 1 2 3 4 5 6; do
  ad user add "$prefix$n" --random-password --userou="OU=$prefix" --use-username-as-cn \
    --given-name="Person$n" --surname=Example --mail-address="user$n@example.test"
done
ad user disable "${prefix}6"
ad computer add "${prefix}pc" --computerou="OU=$prefix"
team="$prefix-team"
dev="$prefix-dev"
ad group add "$team"
ad group add "$dev"
ad group addmembers "$dev" "${prefix}1"
ad group addmembers "$team" "$dev,${prefix}2,${prefix}3,${prefix}4,${prefix}5"
mapped="CN=$team,CN=Users,$suffix"
ldap_read() {
  LDAPTLS_CACERT="$root/ca.pem" ldapsearch -x -LLL -H ldaps://dc.signari.test \
    -D "$reader" -y "$root/reader" -b "$base" "$@"
}
# Record that the accounts and computer are in the same search base.
[[ "$(ldap_read '(objectClass=computer)' dn | grep -c '^dn:')" == 1 ]]
guid() {
  ldap_read "(sAMAccountName=$1)" objectGUID |
    awk '/^objectGUID:: / {print $2}' | base64 -d | od -An -tx1 | tr -d ' \n'
}
remote=$(guid "${prefix}1")
[[ "$remote" =~ ^[0-9a-f]{32}$ ]]
register() {
  cli dir add -kind ldap -org "$org" -slug "$1" -ldap-url "$2" -ldap-flavour ad \
    -ldap-base-dn "$base" -ldap-bind-dn "$reader" -ldap-password-file "$root/reader" \
    -fetch-groups -ldap-ca "$root/ca.pem"
}
register staff ldaps://dc.signari.test
register start ldap://dc.signari.test
for slug in staff start; do
  "$engine" dir test -org "$org" -slug "$slug" | grep 'read 5 people'
  "$engine" dir sync -org "$org" -slug "$slug" >"$work/preview"
  grep -E 'users upstream|create [0-9]+   update' "$work/preview"
  grep -q '6 users upstream' "$work/preview"
  grep -q 'create 5' "$work/preview"
  grep -q 'DRY RUN' "$work/preview"
done
[[ "$(query 'SELECT count(*) FROM core.users')" == 0 ]]
echo "Both TLS transports found six people, excluded the computer and proposed five accounts"
cli group create -org "$org" -group engineering -name Engineering
cli dir group-map -org "$org" -slug staff -remote-group "$mapped" -group engineering
cli dir set -org "$org" -slug staff -dry-run=false
sync_staff() { "$engine" dir sync -org "$org" -slug staff -apply; }
identity() {
  query "SELECT u.id::text || '/' || l.remote_id FROM core.users u JOIN core.directory_links l
    ON l.user_id=u.id WHERE u.email='$1@example.test' AND u.org_id='$org'"
}
members() {
  query "SELECT count(*) FROM core.group_members gm JOIN core.groups g ON g.id=gm.group_id
    WHERE g.name='engineering' AND g.org_id='$org'"
}
active() { query "SELECT count(*) FROM core.users WHERE org_id='$org' AND status='active'"; }
sync_staff | grep 'create 5'
[[ "$(members)" == 5 && "$(active)" == 5 && -z "$(identity user6)" ]]
before=$(identity user1)
[[ "$before" == */"$remote" ]]
echo "All four direct members and the nested member joined"
ad user move "${prefix}1" "OU=Moved,$base"
ad user rename "${prefix}1" --samaccountname="$prefix-new" --force-new-cn="$prefix-new" \
  --mail-address=renamed@example.test
sync_staff | grep 'create 0   update 1   deactivate 0   reactivate 0'
[[ "$(identity renamed)" == "$before" && "$(guid "$prefix-new")" == "$remote" && "$(members)" == 5 ]]
echo "Move and rename kept both identifiers and the inherited group"
ad group removemembers "$team" "$dev,${prefix}4"
ad user disable "${prefix}2"
if sync_staff >"$work/refused" 2>&1; then exit 1; fi
grep -q 'remove 2 of 5 memberships' "$work/refused"
[[ "$(members)" == 5 && "$(active)" == 5 ]]
ad group addmembers "$team" "${prefix}4"
sync_staff | grep 'deactivate 1'
[[ "$(active)" == 4 && "$(members)" == 4 ]]
[[ "$(query "SELECT status FROM core.users WHERE email='user2@example.test'")" == deactivated ]]
[[ "$(query "SELECT count(*) FROM core.group_members gm JOIN core.users u ON u.id=gm.user_id WHERE u.email='renamed@example.test'")" == 0 ]]
ad group addmembers "$team" "$dev"
ad user enable "${prefix}2"
sync_staff | grep 'reactivate 1'
[[ "$(active)" == 5 && "$(members)" == 5 && "$(identity renamed)" == "$before" ]]
sync_staff >"$work/unchanged"
grep -q 'create 0   update 0   deactivate 0   reactivate 0' "$work/unchanged"
grep -q 'no membership changes' "$work/unchanged"
echo "Samba AD sync passed nested removal, rollback, account disable and reactivation"
