"""Check the authorization guide with a separate HTTPS client on loopback."""
import http.client
import json
from pathlib import Path
import re
import ssl
import sys


def require(ok, message):
    if not ok:
        raise SystemExit("AuthZEN example failed: " + message)


source = Path("docs/authorization.md").read_text()
phase = sys.argv[1]
if phase == "models":
    models = [v for v in re.findall(r"^```yaml\n(.*?)^```", source, re.M | re.S)
              if v.startswith("types:\n")]
    require(len(models) == 4, "expected four models")
    for name, model in zip(("model", "folders", "invoice", "posture"), models):
        (Path(sys.argv[2]) / (name + ".yaml")).write_text(model)
    sys.exit(0)

token = sys.stdin.read().strip()
require(token, "no PDP credential")
tls = ssl.create_default_context(cafile="deploy/tls/ca.crt")
base = "https://localhost:8443"
access = "/access/v1/"
posture, denial, batch = [json.loads(v) for v in re.findall(r"^```json\n(.*?)^```", source, re.M | re.S)]
alice = {"type": "user", "id": "alice@example.com"}
document = {"type": "document", "id": "42"}
read = {"name": "read"}


def request(endpoint, question=None, status=200):
    # Use only known endpoints. Never follow a redirect or use a URL from a document.
    conn = http.client.HTTPSConnection("localhost", 8443, context=tls, timeout=10)
    try:
        if question is None:
            conn.request("GET", "/.well-known/authzen-configuration")
        else:
            conn.request("POST", access + endpoint, json.dumps(question), {
                "Authorization": "Bearer " + token, "Content-Type": "application/json",
                "X-Request-ID": "guide-" + phase})
        response = conn.getresponse()
        require(response.status == status, f"{phase} {endpoint} returned HTTP {response.status}")
        if question is not None:
            require(response.getheader("X-Request-ID") == "guide-" + phase, "request ID")
        return json.loads(response.read())
    finally:
        conn.close()


def search(kind, question):
    question = dict(question)
    question["page"] = {"limit": 3 if kind == "resource" else 1}
    found = []
    for _ in range(12):
        response = request("search/" + kind, question)
        results = response["results"]
        require(len(results) <= question["page"]["limit"], "page limit")
        for item in results:
            if kind == "action":
                found.append(item["name"])
            else:
                require(item["type"] == question[kind]["type"], "wrong result type")
                found.append(item["id"])
        page = response.get("page")
        if page is None or page["next_token"] == "":
            return found
        question["page"]["token"] = page["next_token"]
    raise SystemExit("Search did not finish")


if phase == "owner":
    meta = request("metadata")
    require(meta["policy_decision_point"] == base, "issuer mismatch")
    for endpoint in ("evaluation", "evaluations", "search/subject", "search/resource", "search/action"):
        key = endpoint.replace("/", "_") if endpoint.startswith("search") else "access_" + endpoint
        require(meta[key + "_endpoint"] == base + access + endpoint, "discovery " + endpoint)
    answer = request("evaluations", batch)["evaluations"]
    require([x["decision"] for x in answer] == [True, False], "batch example")
    require(answer[1]["context"]["reason"] == "deny_on_first_deny", "batch stop reason")
    single = request("evaluation", {"subject": alice, "action": {"name": "delete"}, "resource": document})
    require(single == denial, "missing session denial differs from guide")
    require(search("action", {"subject": alice, "resource": document}) == ["read", "write"],
            "actions allowed without a second factor")
    catalogue = {"subject": {"type": "service", "id": "catalogue"},
                 "resource": {"type": "document"}, "action": read}
    require(search("resource", catalogue) == [f"doc-{n}" for n in range(1, 8)], "seven documents")
    malformed = request("search/subject", {"resource": document, "action": read}, 400)
    require("decision" not in malformed, "malformed request returned a decision")
    print("AuthZEN discovery, batch, denial, action and resource pages verified")
elif phase == "posture":
    require(posture["context"]["sid"] == "<sid>", "session example")
    posture["context"]["sid"] = "no-live-session"
    require(request("evaluation", posture)["decision"] is False, "missing device session")
    print("AuthZEN device condition refused an absent session")
else:
    require(phase in ("revoked", "inherited", "banned"), "unrecognised test phase")
    expected = phase == "inherited"
    decision = request("evaluation", {"subject": alice, "action": read, "resource": document})
    require(decision["decision"] is expected, phase + " decision")
    for kind, want in (("user", [alice["id"]] if expected else []), ("service", ["billing"])):
        got = search("subject", {"subject": {"type": kind}, "action": read, "resource": document})
        require(got == want, phase + " " + kind + " search")
    print("AuthZEN decision and typed subject search verified for " + phase)
