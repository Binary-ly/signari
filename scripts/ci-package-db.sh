#!/usr/bin/env bash
# Run --prepare after seeding the disposable signari_ci database. Go invokes
# this script with -exec from each package's directory. The same package keeps
# its state across both passes, but cannot change another package's counters.
set -euo pipefail

case "${SIGNARI_TEST_DSN:?}" in
  postgres://*/signari_ci) server=${SIGNARI_TEST_DSN%/*} ;;
  *) echo 'Expected a disposable signari_ci database' >&2; exit 1 ;;
esac

database() {
  local pkg=${1%/}
  # Fail on an unexpected path or a name PostgreSQL would truncate.
  local name=ci_${pkg//\//_}
  [[ $pkg == engine/* && $name =~ ^[a-zA-Z0-9_-]+$ && ${#name} -le 63 ]] ||
    { echo "Invalid test package: $pkg" >&2; return 1; }
  printf '%s' "$name"
}

if [[ $1 == --prepare ]]; then
  cd "$(git rev-parse --show-toplevel)"
  git grep -lF SIGNARI_TEST_DSN -- 'engine/*.go' | sed 's|/[^/]*$||' | sort -u |
    while IFS= read -r pkg; do
      db=$(database "$pkg")
      createdb --maintenance-db="$server/postgres" --template=signari_ci "$db"
      echo "Prepared $db for $pkg"
    done
  exit 0
fi

# No shared fallback. A new indirect database consumer must fail loudly if
# it needs a fixture. The destructive audit tests still have their own DSN.
db=$(database "$(git rev-parse --show-prefix)")
export SIGNARI_TEST_DSN="$server/$db"
exec "$@"
