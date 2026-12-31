#!/usr/bin/env bash
# Only the disposable console job. Read the guide as data, never as code.
set -euo pipefail
work=$1
org=$2
[[ "$org" =~ ^[0-9a-f-]{36}$ && "$SIGNARI_ISSUER" == https://localhost:8443 ]]
[[ "$SIGNARI_DSN" == postgres://signari_engine@127.0.0.1:5432/console_browser ||
   "$SIGNARI_DSN" == postgres://signari_engine@/console_browser_*\?host=* ]]
python3 - <<'PY'
from pathlib import Path
page = Path("docs/mcp-authorization.md").read_text()
if "[mcp-guide.yaml](../interop/mcp-guide.yaml)" not in page:
    raise SystemExit("The tested client must match the MCP guide")
for command in [
    "signari apply -org '<uuid>' -f mcp-guide.yaml",
    "signari client set-grants -client-id tools-desktop -grant-types authorization_code,refresh_token",
    "signari resource add -org '<uuid>' -resource https://127.0.0.1:8779/mcp -name Tools -scopes tools.read",
    "signari resource list -org '<uuid>' -o json",
]:
    if f"`{command}`" not in page:
        raise SystemExit("The commands in the MCP guide and the test disagree")
PY
"$work/signari" apply -org "$org" -f interop/mcp-guide.yaml >/dev/null
"$work/signari" client set-grants -client-id tools-desktop -grant-types authorization_code,refresh_token >/dev/null
"$work/signari" resource add -org "$org" -resource https://127.0.0.1:8779/mcp -name Tools -scopes tools.read >/dev/null
"$work/signari" resource list -org "$org" -o json | python3 -c '
import json, re, sys
rows=[r for r in json.load(sys.stdin) if r["resource"]=="https://127.0.0.1:8779/mcp"]
if len(rows)!=1 or rows[0]["scopes"]!=["tools.read"] or rows[0]["name"]!="Tools" or not re.fullmatch(
    r"https://localhost:8443/\.well-known/oauth-protected-resource/resources/[a-f0-9-]{36}",rows[0]["metadata_url"]):
    raise SystemExit("Unexpected resource list")
print(rows[0]["metadata_url"])
'
