#!/usr/bin/env bash
# Exercise the CLI in a disposable, single-server FreeIPA realm. Run only
# inside the guest in release/evidence/g2.2-freeipa-2026-12-29.md. Discard it afterwards.
set -euo pipefail
umask 077
[[ "${SIGNARI_FREEIPA_TEST:-}" == 1 ]] || { echo "Disposable FreeIPA server required" >&2; exit 1; }
[[ "$EUID" == 0 && "$(hostname -f)" == ipa.signari.test ]]
[[ -x "${1:-}" && "$1" = /* && -f "${2:-}" && "$2" = /* ]]
engine=$1
bind_file=$2
unset SIGNARI_ADMIN_URL SIGNARI_ADMIN_TOKEN SIGNARI_DSN SIGNARI_ROOT_KEY SIGNARI_ROOT_KEY_FILE
unset PGDATABASE PGHOST PGHOSTADDR PGPASSWORD PGUSER PGPORT PGSERVICE PGSERVICEFILE PGOPTIONS
export LC_ALL=C.UTF-8
ipa env realm | grep -Eq '^ *realm: SIGNARI\.TEST$'
ipa --version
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
trap 'echo "FreeIPA check failed at line $LINENO" >&2' ERR
as_pg initdb --no-sync -D "$pg/data" --auth-local=trust --auth-host=reject --locale=C -E UTF8 >/dev/null
as_pg pg_ctl -D "$pg/data" -l "$pg/log" -o "-c listen_addresses='' -k $pg" -w start >/dev/null
db="postgres://postgres@/postgres?host=$pg"
SIGNARI_DSN="$db" "$engine" migrate bootstrap >/dev/null
export SIGNARI_DSN="postgres://signari_engine@/postgres?host=$pg"
export SIGNARI_ROOT_KEY_FILE="$work/root.key"
openssl rand -base64 32 > "$SIGNARI_ROOT_KEY_FILE"
cli() { "$engine" "$@" >/dev/null; }
cli migrate up
cli instance create -issuer https://id.signari.test -name "FreeIPA test"
query() { psql -X -qAt -v ON_ERROR_STOP=1 "$db" -c "SET ROLE signari_maintenance; $1"; }
org=$(query "INSERT INTO core.organizations (instance_id,slug,display_name)
  SELECT id,'staff','Staff' FROM core.instances RETURNING id")
[[ "$org" =~ ^[a-f0-9-]{36}$ ]]

# Select the test accounts by login so group removal leaves them in scope.
prefix="sg$(openssl rand -hex 4)"
suffix=dc=signari,dc=test
base="cn=users,cn=accounts,$suffix"
reader="uid=signari-sync,cn=sysaccounts,cn=etc,$suffix"
for n in 1 2 3 4 5; do
  ipa user-add "$prefix$n" --first="Tester$n" --last=Example --email="user$n@example.test" >/dev/null
done
ipa group-add "$prefix-team" --desc="Test team" >/dev/null
ipa group-add-member "$prefix-team" --users="$prefix"{1,2,3,4,5} >/dev/null
member="cn=$prefix-team,cn=groups,cn=accounts,$suffix"
filter="(&(objectClass=posixAccount)(uid=$prefix*))"
register() {
  "$engine" dir add -org "$org" -kind ldap -slug "$1" -ldap-url "$2" \
    -ldap-bind-dn "$reader" -ldap-password-file "$bind_file" -ldap-base-dn "$base" \
    -ldap-flavour freeipa -filter "$3" -ldap-ca "$4" -fetch-groups
}
if register invalid ldaps://ipa.signari.test '(uid=unfinished' /etc/ipa/ca.crt >"$work/error" 2>&1; then exit 1; fi
grep -q 'invalid LDAP filter' "$work/error"
if "$engine" dir add -kind ldap -org "$org" -slug ambiguous -ldap-bind-dn "$reader" \
  -ldap-password= -ldap-password-file "$bind_file" >"$work/error" 2>&1; then exit 1; fi
grep -q 'choose either' "$work/error"
[[ "$(query 'SELECT count(*) FROM core.directory_sources')" == 0 ]]
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=unrelated.test \
  -keyout "$work/key" -out "$work/wrong.crt" 2>/dev/null
register untrusted ldaps://ipa.signari.test "$filter" "$work/wrong.crt" >/dev/null
if "$engine" dir test -org "$org" -slug untrusted >"$work/error" 2>&1; then exit 1; fi
grep -q 'unknown authority' "$work/error"
echo "Invalid filters, conflicting password options and an untrusted certificate were refused"
register staff ldaps://ipa.signari.test "$filter" /etc/ipa/ca.crt >/dev/null
register start ldap://ipa.signari.test "$filter" /etc/ipa/ca.crt >/dev/null
for slug in staff start; do
  "$engine" dir test -org "$org" -slug "$slug" | grep 'read 5 people'
  "$engine" dir sync -org "$org" -slug "$slug" >"$work/preview"
  grep -q '5 users upstream' "$work/preview"
  grep -q 'create 5' "$work/preview"
  grep -q 'DRY RUN' "$work/preview"
done
[[ "$(query 'SELECT count(*) FROM core.users')" == 0 ]]
echo "LDAPS and StartTLS returned five filtered people without writing accounts"
cli group create -org "$org" -group engineering -name Engineering
cli dir group-map -org "$org" -slug staff -remote-group "$member" -group engineering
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
[[ "$(members)" == 5 && "$(active)" == 5 ]]
sync_staff | grep 'create 0   update 0   deactivate 0   reactivate 0'
before=$(identity user1)
[[ -n "$before" ]]
remote=$(ipa user-show "${prefix}1" --all --raw | awk 'tolower($1)=="ipauniqueid:" {print $2}')
[[ -n "$remote" && "$before" == */"$remote" ]]
ipa user-mod "${prefix}1" --rename="$prefix-renamed" --email=renamed@example.test --displayname="New name" >/dev/null
sync_staff | grep 'create 0   update 1   deactivate 0   reactivate 0'
[[ "$(identity renamed)" == "$before" && "$(members)" == 5 ]]
echo "Rename kept the local ID, FreeIPA identifier and mapped membership"
query "UPDATE core.users SET email_verified_at=now() WHERE org_id='$org' AND email='user2@example.test'"
ipa user-disable "${prefix}2" >/dev/null
ipa user-disable "${prefix}3" >/dev/null
ipa group-remove-member "$prefix-team" --users="${prefix}5" >/dev/null
if sync_staff >"$work/refused" 2>&1; then exit 1; fi
grep -q 'deactivate 2 of 5 active users' "$work/refused"
[[ "$(active)" == 5 && "$(members)" == 5 ]]
ipa user-enable "${prefix}3" >/dev/null
sync_staff | grep 'deactivate 1'
[[ "$(active)" == 4 && "$(members)" == 4 ]]
[[ "$(query "SELECT status FROM core.users WHERE email='user2@example.test'")" == deactivated ]]
[[ "$(query "SELECT count(*) FROM core.group_members gm JOIN core.users u ON u.id=gm.user_id WHERE u.email='user5@example.test'")" == 0 ]]
returning=$(identity user2)
[[ -n "$returning" ]]
ipa user-mod "${prefix}2" --email=returning@example.test --displayname="Returning person" >/dev/null
ipa user-enable "${prefix}2" >/dev/null
ipa group-add-member "$prefix-team" --users="${prefix}5" >/dev/null
"$engine" dir sync -org "$org" -slug staff | grep 'create 0   update 1   deactivate 0   reactivate 1'
[[ "$(active)" == 4 && "$(identity user2)" == "$returning" ]]
sync_staff | grep 'create 0   update 1   deactivate 0   reactivate 1'
if [[ "$(identity returning)" != "$returning" || -n "$(identity user2)" ]]; then
  echo "Reactivation did not preserve the same identity under only the new address" >&2
  exit 1
fi
[[ "$(active)" == 5 && "$(members)" == 5 && "$(identity renamed)" == "$before" ]]
[[ "$(query "SELECT email_verified_at IS NULL FROM core.users WHERE email='returning@example.test'")" == t ]]
echo "The same account returned with its new address and no verification carried over"
sync_staff | grep 'create 0   update 0   deactivate 0   reactivate 0'
echo "FreeIPA sync passed the 20% limit, rollback, suspension, reactivation and group checks"
