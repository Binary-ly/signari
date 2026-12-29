#!/bin/bash
# Start both consoles on a private database and compare their list views.
# Set PARITY_OUT to retain a new directory of diagnostic files.
set -euo pipefail
source "$(dirname "$0")/parity-env.sh"
db=${PARITY_DB:-signari_parity_screens}
parity_database "$db"
export DATABASE_URL="$(parity_dsn signari_admin "$db")"
export CONSOLE_MAINTENANCE_URL="$(parity_dsn postgres "$db")"
PARITY_PHP_DIR="$PHP_DIR" PARITY_OUT="$OUT" \
  go -C "$ROOT/admin-go" test -tags parity -count=1 -timeout 30m \
  -run '^Test(BothConsolesShowTheSameRows|TheComparisonTakesOutOnlyWhatItSays)$' -v ./tests
