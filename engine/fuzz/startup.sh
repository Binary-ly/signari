#!/usr/bin/env bash
# Check only startup. Do not run a sustained campaign or use an external corpus.
set -euo pipefail

out=${1:?supply the directory of compiled targets}
manifest=$(dirname "$0")/oss-fuzz-build.sh
total=0
passed=0
printf '\n| Target | Startup |\n|---|---|\n'
while read -r helper package function target; do
  [[ "$helper" == compile_native_go_fuzzer ]] || continue
  [[ "$target" =~ ^[a-zA-Z0-9_]+$ ]] || exit 1
  total=$((total + 1))
  if [[ ! -x "$out/$target" ]]; then
    result=missing
  elif timeout -k 5s 30s "$out/$target" -runs=1 -timeout=5 </dev/null >&2; then
    result=passed
    passed=$((passed + 1))
  else
    result="failed (exit $?)"
    echo "$package.$function failed to start" >&2
  fi
  printf '| `%s` | %s |\n' "$target" "$result"
done < "$manifest"
printf '\n%d of %d targets passed.\n' "$passed" "$total"
[[ "$total" -gt 0 && "$passed" -eq "$total" ]]
