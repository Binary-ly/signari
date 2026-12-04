#!/bin/bash
# The console commands, run by the PHP console and by this one on the same database: their
# stdout, stderr and exit status must be the same, and so must the rows operator-create
# makes. Also, each console's migrations must find the other's tables, in either order.
#
# Needs PostgreSQL trusting loopback, Go, PHP 8.4 with admin/vendor installed, and this
# repository's engine. Writes what it compares to $PARITY_OUT (default
# /tmp/console-parity-commands) and ends with "PARITY: <same> same, <differ> differ".
#
#   1. Two databases at the engine's head. signari_parity is migrated by PHP first, then
#      Go; signari_parity_go is migrated by Go first, then PHP. Both orders must succeed
#      and leave every migration recorded once.
#   2. On signari_parity, one organisation with one person and one with nobody, then each
#      command run by both consoles: stdout, stderr and the exit status diffed. The
#      operator-create successes use two addresses, masked with the password; the rows
#      they make are compared column by column, and PHP checks the Go account's password
#      against the hash Go stored.
set -uo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
PSQL="psql -h localhost -U postgres -v ON_ERROR_STOP=1 -Atq"
OUT=${PARITY_OUT:-/tmp/console-parity-commands}
rm -rf "$OUT" && mkdir -p "$OUT"
KEY="base64:$(head -c 32 /dev/urandom | base64)"

cd "$ROOT/admin-go" && go build -o "$OUT/console" . || exit 1
cd "$ROOT/engine"
for db in signari_parity signari_parity_go; do
  $PSQL -d postgres -c "DROP DATABASE IF EXISTS $db" -c "CREATE DATABASE $db"
  SIGNARI_DSN=postgres://postgres@localhost:5432/$db go run ./cmd/signari migrate bootstrap > /dev/null
  SIGNARI_DSN=postgres://signari_engine@localhost:5432/$db go run ./cmd/signari migrate up > /dev/null
done

php_env() { # php_env <database>
  cat > "$ROOT/admin/.env" <<EOF
APP_NAME=Signari
APP_ENV=production
APP_KEY=$KEY
APP_DEBUG=false
APP_URL=http://localhost
DB_CONNECTION=pgsql
DB_HOST=127.0.0.1
DB_PORT=5432
DB_DATABASE=$1
DB_USERNAME=signari_admin
DB_PASSWORD=
SESSION_DRIVER=database
CACHE_STORE=database
QUEUE_CONNECTION=database
EOF
}
php_run() { (cd "$ROOT/admin" && php artisan "$@"); }
go_run() { # go_run <database> <args...>
  local db=$1; shift
  (cd "$ROOT/admin-go" && DATABASE_URL="postgres://signari_admin@localhost:5432/$db?sslmode=disable" APP_KEY=$KEY APP_ENV=production "$OUT/console" "$@")
}

echo "== migrations, PHP then Go (signari_parity)"
php_env signari_parity
php_run migrate --force --no-interaction || echo "PHP MIGRATE FAILED"
go_run signari_parity migrate --force || echo "GO MIGRATE FAILED"
$PSQL -d signari_parity -c "select batch || ' ' || migration from admin.migrations order by id"
echo "== migrations, Go then PHP (signari_parity_go)"
php_env signari_parity_go
go_run signari_parity_go migrate --force || echo "GO MIGRATE FAILED"
php_run migrate --force --no-interaction || echo "PHP MIGRATE FAILED"
$PSQL -d signari_parity_go -c "select batch || ' ' || migration from admin.migrations order by id"
for db in signari_parity signari_parity_go; do
  echo "== $db: admin's tables, migrations recorded twice (want 0), and admin.users' columns"
  $PSQL -d "$db" -c "select string_agg(table_name, ' ' order by table_name) from information_schema.tables where table_schema = 'admin'"
  $PSQL -d "$db" -c "select count(*) - count(distinct migration) from admin.migrations"
  $PSQL -d "$db" -c "select string_agg(column_name || ':' || data_type, ' ' order by ordinal_position) from information_schema.columns where table_schema = 'admin' and table_name = 'users'"
done
php_env signari_parity

echo "== fixtures"
ORG=$($PSQL -d signari_parity -c "with i as (insert into core.instances (issuer, display_name) values ('https://parity.invalid', 'Parity') returning id)
  insert into core.organizations (instance_id, slug, display_name) select id, 'parity', 'Parity' from i returning id::text")
EMPTY=$($PSQL -d signari_parity -c "insert into core.organizations (instance_id, slug, display_name)
  select id, 'parity-empty', 'Parity empty' from core.instances where issuer = 'https://parity.invalid' returning id::text")
$PSQL -d signari_parity -c "insert into core.users (org_id, user_handle, username, email, status)
  values ('$ORG'::uuid, decode(repeat('ab', 64), 'hex'), 'parity-person', 'parity-person@example.test', 'active')"
UPPER=$(echo "$ORG" | tr a-f A-F)
echo "org=$ORG empty=$EMPTY"

pass=0; fail=0
verdict() { # verdict <name>: compares the two runs' files
  local name=$1
  if cmp -s "$OUT/$name.php.out" "$OUT/$name.go.out" && cmp -s "$OUT/$name.php.err" "$OUT/$name.go.err" &&
     cmp -s "$OUT/$name.php.code" "$OUT/$name.go.code"; then
    echo "SAME     $name (exit $(cat "$OUT/$name.go.code"))"; pass=$((pass+1))
  else
    echo "DIFFERS  $name (php exit $(cat "$OUT/$name.php.code"), go exit $(cat "$OUT/$name.go.code"))"; fail=$((fail+1))
    diff "$OUT/$name.php.out" "$OUT/$name.go.out" | head -20
    diff "$OUT/$name.php.err" "$OUT/$name.go.err" | head -10
  fi
}
same() { # same <name> <args...>: runs both consoles with the same arguments
  local name=$1; shift
  php_run "$@" > "$OUT/$name.php.out" 2> "$OUT/$name.php.err" < /dev/null; echo $? > "$OUT/$name.php.code"
  go_run signari_parity "$@" > "$OUT/$name.go.out" 2> "$OUT/$name.go.err" < /dev/null; echo $? > "$OUT/$name.go.code"
  verdict "$name"
}

echo "== the commands"
same boundary            signari:verify-boundary
same boundary-org        signari:verify-boundary --org="$ORG"
same boundary-empty      signari:verify-boundary --org="$EMPTY"
same smoke               signari:read-model-smoke
same smoke-org           signari:read-model-smoke --org="$ORG"
same create-not-glass    signari:operator-create parity-x@example.test
same create-not-address  signari:operator-create --break-glass not-an-address
same create-localhost    signari:operator-create --break-glass root@localhost
same create-upper-org    signari:operator-create --break-glass --org="$UPPER" parity-x@example.test
same create-blank-org    signari:operator-create --break-glass --org= parity-x@example.test

# The successes, each console making its own account, the address first and the options
# after it: the output with the address and password masked.
php_run signari:operator-create php-glass@example.test --break-glass --name=Glass --org="$ORG" > "$OUT/create.php.raw" 2> "$OUT/create.php.err" < /dev/null; echo $? > "$OUT/create.php.code"
go_run signari_parity signari:operator-create go-glass@example.test --break-glass --name=Glass --org="$ORG" > "$OUT/create.go.raw" 2> "$OUT/create.go.err" < /dev/null; echo $? > "$OUT/create.go.code"
for side in php go; do
  sed -e "s/$side-glass@example.test/EMAIL/g" "$OUT/create.$side.raw" |
    awk 'prev == "Its password, shown this once:" { print "  PASSWORD"; prev = $0; next } { print; prev = $0 }' > "$OUT/create.$side.out"
done
verdict create
same create-exists       signari:operator-create --break-glass php-glass@example.test
php_run signari:operator-create php-plain@example.test --break-glass > /dev/null 2>&1 < /dev/null
go_run signari_parity signari:operator-create go-plain@example.test --break-glass > /dev/null 2>&1 < /dev/null

echo "== the rows made"
ROW="name || ' ' || coalesce(org_id::text, '-') || ' glass=' || break_glass || ' signari_user=' || coalesce(signari_user_id::text, '-')
  || ' secret=' || coalesce(app_authentication_secret, '-') || ' codes=' || coalesce(app_authentication_recovery_codes, '-')
  || ' remember=' || coalesce(remember_token, '-') || ' verified=' || coalesce(email_verified_at::text, '-')
  || ' hash=' || left(password, 7) || '/' || length(password) || ' stamped=' || (created_at is not null and updated_at is not null)"
for kind in glass plain; do
  P=$($PSQL -d signari_parity -c "select $ROW from admin.users where email = 'php-$kind@example.test'")
  G=$($PSQL -d signari_parity -c "select $ROW from admin.users where email = 'go-$kind@example.test'")
  echo "php $kind: $P"; echo "go  $kind: $G"
  if [ -n "$P" ] && [ "$P" = "$G" ]; then echo "SAME     row-$kind"; pass=$((pass+1)); else echo "DIFFERS  row-$kind"; fail=$((fail+1)); fi
done

echo "== PHP's password_verify takes the Go account's password against the hash Go stored"
password=$(awk 'prev == "Its password, shown this once:" { sub(/^  /, ""); print; exit } { prev = $0 }' "$OUT/create.go.raw")
hash=$($PSQL -d signari_parity -c "select password from admin.users where email = 'go-glass@example.test'")
if php -r 'exit(password_verify($argv[1], $argv[2]) && !password_verify($argv[1] . "x", $argv[2]) ? 0 : 1);' -- "$password" "$hash"; then
  echo "SAME     php-verifies-go-hash"; pass=$((pass+1))
else
  echo "DIFFERS  php-verifies-go-hash"; fail=$((fail+1))
fi
echo "PARITY: $pass same, $fail differ"
[ "$fail" -eq 0 ]
