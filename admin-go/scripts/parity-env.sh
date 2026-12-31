# Shared by the two parity checks. Only the cluster created below is used.
# A caller's database URL, PHP environment file or existing output directory
# must never be replaced during a comparison.
set -euo pipefail
umask 077
ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
if [[ ! -f "$ROOT/admin/vendor/autoload.php" ]]; then
  echo "Install the locked dependencies in admin/ first." >&2
  exit 1
fi
PGBIN=$(pg_config --bindir)
WORK=$(mktemp -d /tmp/signari-parity.XXXXXXXX)
PHP_DIR="$WORK/admin"

parity_cleanup() {
  local rc=$?
  trap - EXIT
  if [[ -f "$WORK/data/postmaster.pid" ]]; then
    if ! "$PGBIN/pg_ctl" -D "$WORK/data" -m fast -w stop >/dev/null; then
      echo "Could not stop the test database in $WORK" >&2
      exit 1
    fi
  fi
  rm -rf -- "$WORK"
  exit "$rc"
}
trap parity_cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

OUT="$WORK/results"
if [[ -n "${PARITY_OUT:-}" ]]; then
  mkdir -p -- "$PARITY_OUT"
  OUT=$(mktemp -d "$(cd -- "$PARITY_OUT" && pwd)/results.XXXXXXXX")
  echo "Parity results in $OUT"
else
  mkdir "$OUT"
fi

# Run Laravel in a separate tree so even its configuration cache belongs
# to this run. Only include files needed to boot the PHP console.
mkdir -p "$PHP_DIR"/storage/{app,logs,framework/{cache/data,sessions,views}}
(cd "$ROOT/admin" && tar --exclude='bootstrap/cache/*.php' -cf - \
  app artisan bootstrap composer.json composer.lock config database/migrations lang public resources routes vendor) |
  (cd "$PHP_DIR" && tar -xf -)

unset PGHOSTADDR PGSERVICE PGSERVICEFILE PGOPTIONS PGDATABASE PGPASSWORD PGPASSFILE DB_URL DATABASE_URL CONSOLE_MAINTENANCE_URL
export PGHOST="$WORK" PGPORT=5432 PGUSER=postgres
"$PGBIN/initdb" -D "$WORK/data" -U postgres --no-locale --encoding=UTF8 --auth-local=trust --auth-host=scram-sha-256 > "$WORK/init.log"
"$PGBIN/pg_ctl" -D "$WORK/data" -l "$WORK/postgres.log" \
  -o "-c listen_addresses='' -c unix_socket_directories='$WORK' -c unix_socket_permissions=0700" -w start >/dev/null

parity_sql() {
  "$PGBIN/psql" -X -v ON_ERROR_STOP=1 -Atq "$@"
}
[[ "$(parity_sql -d postgres -c "SHOW data_directory")" == "$(cd "$WORK/data" && pwd -P)" ||
   "$(parity_sql -d postgres -c "SHOW data_directory")" == "$WORK/data" ]] || exit 1

go -C "$ROOT/engine" build -o "$WORK/signari" ./cmd/signari
parity_dsn() {
  printf 'postgres://%s@localhost/%s?host=%s&sslmode=disable' "$1" "$2" "$WORK"
}
parity_database() {
  local name=$1
  [[ "$name" =~ ^[a-z][a-z0-9_]{0,62}$ ]] || { echo "Invalid test database name" >&2; exit 1; }
  "$PGBIN/createdb" -- "$name"
  SIGNARI_DSN=$(parity_dsn postgres "$name") "$WORK/signari" migrate bootstrap >/dev/null
  SIGNARI_DSN=$(parity_dsn signari_engine "$name") "$WORK/signari" migrate up >/dev/null
}
