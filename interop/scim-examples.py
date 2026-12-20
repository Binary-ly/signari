"""Replay the guide's JSON operations on the isolated console job's engine."""
import http.client
import json
from pathlib import Path
import re
import ssl
import sys

token = sys.stdin.read().strip()
if not token:
    raise SystemExit("No test source token")
base = "/scim/v2/"
schema = "urn:ietf:params:scim:schemas:"
context = ssl.create_default_context(cafile="deploy/tls/ca.crt")


def request(method, resource, payload=None, expect=200):
    # Fixed loopback origin. Do not follow redirects or print data or credentials.
    conn = http.client.HTTPSConnection("localhost", 8443, context=context, timeout=10)
    try:
        headers = {"Authorization": "Bearer " + token, "Content-Type": "application/scim+json"}
        conn.request(method, base + resource, None if payload is None else json.dumps(payload), headers)
        response = conn.getresponse()
        if response.status != expect:
            raise RuntimeError(f"{method} {resource.split('/')[0]} expected {expect}, got {response.status}")
        return json.loads(response.read())
    finally:
        conn.close()


def person(name):
    email = name + "@example.test"
    return request("POST", "Users", {
        "schemas": [schema + "core:2.0:User"], "externalId": name, "userName": email,
        "active": True, "emails": [{"value": email, "primary": True}]}, 201)["id"]


def patch(resource, op, expect=200):
    request("PATCH", resource, {"schemas": [schema + "api:messages:2.0:PatchOp"],
                                "Operations": [op]}, expect)


# Only JSON data is read from the guide. No document text is executed as code.
text = Path("docs/scim-source.md").read_text()
blocks = re.findall(r"^```json\n(.*?)^```", text, re.M | re.S)
active = [b for b in blocks if '"active"' in b and "// Entra:" in b]
members = [b for b in blocks if "abc-123" in b and "// Entra:" in b]
if len(active) != 1 or len(members) != 1:
    raise SystemExit("Expected one user and one group example")


def operations(block, count):
    items = [json.loads(line.split("// Entra:", 1)[0]) for line in block.splitlines() if line.strip()]
    if len(items) != count:
        raise SystemExit(f"Expected {count} operations")
    return items


alice, bob = person("alice"), person("bob")
for i, op in enumerate(operations(members[0].replace("abc-123", alice), 3)):
    group = request("POST", "Groups", {
        "schemas": [schema + "core:2.0:Group"], "displayName": f"Readers {i}",
        "externalId": f"readers-{i}", "members": [{"value": alice}, {"value": bob}]}, 201)
    path = "Groups/" + group["id"]
    patch(path, op)
    if [m["value"] for m in request("GET", path)["members"]] != [bob]:
        raise RuntimeError("Group must retain only the other member")
print("Three documented member removals preserved the other member")

for i, op in enumerate(operations(active[0], 5)):
    path = "Users/" + person(f"reader-{i}")
    if request("GET", path)["active"] is not True:
        raise RuntimeError("User must start active")
    patch(path, op)
    if request("GET", path)["active"] is not False:
        raise RuntimeError("The user remained active")
print("Five documented deactivations confirmed by reading the users back")
patch("Users/" + bob, {"op": "replace", "path": "active", "value": "unknown"}, 400)
if request("GET", "Users/" + bob)["active"] is not True:
    raise RuntimeError("Invalid change modified the user")
print("Invalid change refused and user remained active")
