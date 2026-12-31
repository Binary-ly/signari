#!/bin/bash
# The console commands, run by the PHP console and by this one on the same database: their
# stdout, stderr and exit status must be the same, and so must the rows operator-create
# makes. Also, each console's migrations must find the other's tables, in either order.
#
# Set PARITY_OUT to retain comparisons in a new private directory.
# Synthetic passwords stay in the disposable work directory.
#
#   1. Two databases at the engine's head. signari_parity is migrated by PHP first, then
#      Go; signari_parity_go is migrated by Go first, then PHP. Both orders must succeed
#      and leave every migration recorded once.
#   2. On signari_parity, one organisation with one person and one with nobody, then each
#      command run by both consoles: stdout, stderr and the exit status diffed. The
#      operator-create successes use two addresses, masked with the password; the rows
#      they make are compared column by column, and PHP checks the Go account's password
#      against the hash Go stored.
set -euo pipefail
source "$(dirname "$0")/parity-env.sh"
KEY="base64:$(openssl rand -base64 32)"
go -C "$ROOT/admin-go" build -o "$WORK/console" .
for db in signari_parity signari_parity_go; do
  parity_database "$db"
done

php_env() { PHP_DB=$1; }
php_run() {
  (cd "$PHP_DIR" && env -i PATH="$PATH" HOME="$WORK" APP_NAME=Signari APP_ENV=production \
    APP_KEY="$KEY" APP_DEBUG=false APP_URL=http://localhost DB_CONNECTION=pgsql \
    DB_HOST="$WORK" DB_PORT=5432 DB_DATABASE="$PHP_DB" DB_USERNAME=signari_admin \
    SESSION_DRIVER=database CACHE_STORE=database QUEUE_CONNECTION=database php artisan "$@")
}
go_run() {
  local db=$1; shift
  (cd "$WORK" && env -i PATH="$PATH" HOME="$WORK" DATABASE_URL="$(parity_dsn signari_admin "$db")" \
    APP_KEY="$KEY" APP_ENV=production "$WORK/console" "$@")
}

echo "== migrations, PHP then Go (signari_parity)"
php_env signari_parity
php_run migrate --force --no-interaction
go_run signari_parity migrate --force
parity_sql -d signari_parity -c "select batch || ' ' || migration from admin.migrations order by id"
echo "== migrations, Go then PHP (signari_parity_go)"
php_env signari_parity_go
go_run signari_parity_go migrate --force
php_run migrate --force --no-interaction
parity_sql -d signari_parity_go -c "select batch || ' ' || migration from admin.migrations order by id"
for db in signari_parity signari_parity_go; do
  echo "== $db: admin's tables, migrations recorded twice (want 0), and admin.users' columns"
  parity_sql -d "$db" -c "select table_name from information_schema.tables where table_schema = 'admin' order by table_name" > "$OUT/$db.tables"
  duplicates=$(parity_sql -d "$db" -c "select count(*) - count(distinct migration) from admin.migrations")
  echo "$duplicates"
  [[ $duplicates = 0 ]] || exit 1
  parity_sql -d "$db" -c "select migration from admin.migrations order by migration" > "$OUT/$db.migrations"
  test -s "$OUT/$db.migrations"
  parity_sql -d "$db" -c "select column_name, data_type, is_nullable from information_schema.columns where table_schema = 'admin' and table_name = 'users' order by column_name" > "$OUT/$db.columns"
done
for kind in tables migrations columns; do
  test -s "$OUT/signari_parity.$kind"
  cmp "$OUT/signari_parity.$kind" "$OUT/signari_parity_go.$kind"
done
php_env signari_parity

echo "== fixtures"
ORG=$(parity_sql -d signari_parity -c "with i as (insert into core.instances (issuer, display_name) values ('https://parity.invalid', 'Parity') returning id)
  insert into core.organizations (instance_id, slug, display_name) select id, 'parity', 'Parity' from i returning id::text")
EMPTY=$(parity_sql -d signari_parity -c "insert into core.organizations (instance_id, slug, display_name)
  select id, 'parity-empty', 'Parity empty' from core.instances where issuer = 'https://parity.invalid' returning id::text")
parity_sql -d signari_parity -c "insert into core.users (org_id, user_handle, username, email, status)
  values ('$ORG'::uuid, decode(repeat('ab', 64), 'hex'), 'parity-person', 'parity-person@example.test', 'active')"
UPPER=$(echo "$ORG" | tr a-f A-F)
echo "org=$ORG empty=$EMPTY"

pass=0; fail=0
verdict() { # verdict <name> <expected exit code>
  local name=$1 expected=$2
  if [[ $(cat "$OUT/$name.php.code") == "$expected" ]] &&
     cmp -s "$OUT/$name.php.out" "$OUT/$name.go.out" && cmp -s "$OUT/$name.php.err" "$OUT/$name.go.err" &&
     cmp -s "$OUT/$name.php.code" "$OUT/$name.go.code"; then
    echo "SAME     $name (exit $(cat "$OUT/$name.go.code"))"; pass=$((pass+1))
  else
    echo "DIFFERS  $name (expected $expected, php exit $(cat "$OUT/$name.php.code"), go exit $(cat "$OUT/$name.go.code"))"; fail=$((fail+1))
    diff "$OUT/$name.php.out" "$OUT/$name.go.out" | head -20 || true
    diff "$OUT/$name.php.err" "$OUT/$name.go.err" | head -10 || true
  fi
}
capture() {
  local name=$1 side=$2 code=0
  shift 2
  "$@" > "$WORK/$name.$side.raw" 2> "$OUT/$name.$side.err" < /dev/null || code=$?
  echo "$code" > "$OUT/$name.$side.code"
  if [[ $name != create ]]; then
    cp "$WORK/$name.$side.raw" "$OUT/$name.$side.out"
  fi
}
same() {
  local name=$1 expected=$2; shift 2
  capture "$name" php php_run "$@"
  capture "$name" go go_run signari_parity "$@"
  verdict "$name" "$expected"
}

echo "== the commands"
same boundary            0 signari:verify-boundary
same boundary-org        0 signari:verify-boundary --org="$ORG"
same boundary-empty      1 signari:verify-boundary --org="$EMPTY"
same smoke               0 signari:read-model-smoke
same smoke-org           0 signari:read-model-smoke --org="$ORG"
same create-not-glass    1 signari:operator-create parity-x@example.test
same create-not-address  1 signari:operator-create --break-glass not-an-address
same create-localhost    1 signari:operator-create --break-glass root@localhost
same create-upper-org    1 signari:operator-create --break-glass --org="$UPPER" parity-x@example.test
same create-blank-org    1 signari:operator-create --break-glass --org= parity-x@example.test

# The successes, each console making its own account, the address first and the options
# after it: the output with the address and password masked.
capture create php php_run signari:operator-create php-glass@example.test --break-glass --name=Glass --org="$ORG"
capture create go go_run signari_parity signari:operator-create go-glass@example.test --break-glass --name=Glass --org="$ORG"
for side in php go; do
  sed -e "s/$side-glass@example.test/EMAIL/g" "$WORK/create.$side.raw" |
    awk 'prev == "Its password, shown this once:" { print "  PASSWORD"; prev = $0; next } { print; prev = $0 }' > "$OUT/create.$side.out"
done
verdict create 0
same create-exists       1 signari:operator-create --break-glass php-glass@example.test
php_run signari:operator-create php-plain@example.test --break-glass > /dev/null 2>&1 < /dev/null
go_run signari_parity signari:operator-create go-plain@example.test --break-glass > /dev/null 2>&1 < /dev/null

echo "== the rows made"
ROW="name || ' ' || coalesce(org_id::text, '-') || ' glass=' || break_glass || ' signari_user=' || coalesce(signari_user_id::text, '-')
  || ' secret=' || coalesce(app_authentication_secret, '-') || ' codes=' || coalesce(app_authentication_recovery_codes, '-')
  || ' remember=' || coalesce(remember_token, '-') || ' verified=' || coalesce(email_verified_at::text, '-')
  || ' hash=' || left(password, 7) || '/' || length(password) || ' stamped=' || (created_at is not null and updated_at is not null)"
for kind in glass plain; do
  P=$(parity_sql -d signari_parity -c "select $ROW from admin.users where email = 'php-$kind@example.test'")
  G=$(parity_sql -d signari_parity -c "select $ROW from admin.users where email = 'go-$kind@example.test'")
  echo "php $kind: $P"; echo "go  $kind: $G"
  if [ -n "$P" ] && [ "$P" = "$G" ]; then echo "SAME     row-$kind"; pass=$((pass+1)); else echo "DIFFERS  row-$kind"; fail=$((fail+1)); fi
done

echo "== PHP's password_verify takes the Go account's password against the hash Go stored"
password=$(awk 'prev == "Its password, shown this once:" { sub(/^  /, ""); print; exit } { prev = $0 }' "$WORK/create.go.raw")
hash=$(parity_sql -d signari_parity -c "select password from admin.users where email = 'go-glass@example.test'")
if [[ -n $password && -n $hash ]] && printf '%s\n%s\n' "$password" "$hash" |
  php -r '$p = rtrim(fgets(STDIN)); $h = rtrim(fgets(STDIN));
          exit(password_verify($p, $h) && !password_verify($p . "x", $h) ? 0 : 1);'; then
  echo "SAME     php-verifies-go-hash"; pass=$((pass+1))
else
  echo "DIFFERS  php-verifies-go-hash"; fail=$((fail+1))
fi
echo "PARITY: $pass same, $fail differ"
[[ "$fail" -eq 0 && "$pass" -eq 15 ]]
