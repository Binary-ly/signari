#!/bin/bash
# Both consoles on one database, every screen's rows compared: tests/parity_screens_test.go,
# against a database of its own at the engine's head, which it plants and nothing keeps.
#
# Needs PostgreSQL trusting loopback, Go, PHP 8.4 with admin/vendor installed, and this
# repository's engine. The pages of any view that differs are written to $PARITY_OUT
# (default /tmp/console-parity-screens).
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
DB=${PARITY_DB:-signari_parity_screens}
PSQL="psql -h localhost -U postgres -v ON_ERROR_STOP=1 -Atq"
OUT=${PARITY_OUT:-/tmp/console-parity-screens}
rm -rf "$OUT" && mkdir -p "$OUT"

$PSQL -d postgres -c "DROP DATABASE IF EXISTS $DB" -c "CREATE DATABASE $DB"
(cd "$ROOT/engine" &&
  SIGNARI_DSN=postgres://postgres@localhost:5432/$DB go run ./cmd/signari migrate bootstrap > /dev/null &&
  SIGNARI_DSN=postgres://signari_engine@localhost:5432/$DB go run ./cmd/signari migrate up > /dev/null)

cd "$ROOT/admin-go"
DATABASE_URL="postgres://signari_admin@localhost:5432/$DB?sslmode=disable" \
CONSOLE_MAINTENANCE_URL="postgres://postgres@localhost:5432/$DB?sslmode=disable" \
PARITY_PHP_DIR="$ROOT/admin" PARITY_OUT="$OUT" \
  go test -tags parity -count=1 -timeout 30m -run TestBothConsolesShowTheSameRows -v ./tests
