"""Run the provider guide only against the CI job's disposable Admin API."""

import json
import os
import ssl
import subprocess
import sys
import tempfile
import time
from http.client import HTTPSConnection
from pathlib import Path
from uuid import UUID

SOURCE = Path(__file__).resolve().parents[1] / "terraform-provider-signari"
ENDPOINT = "https://127.0.0.1:18548"


def check(ok, message):
    if not ok:
        raise SystemExit(message)


def exercise(directory, cli, plugin_dir):
    check(os.environ["SIGNARI_E2E_ENDPOINT"] == ENDPOINT, "expected the loopback fixture")
    token = os.environ["SIGNARI_E2E_TOKEN"]
    org = str(UUID(os.environ["SIGNARI_E2E_ORG_ID"]))
    ca = os.environ["SIGNARI_ADMIN_CA_FILE"]
    trust = ssl.create_default_context(cafile=ca)
    overrides = directory / "dev.tfrc"
    overrides.write_text('provider_installation {\n  dev_overrides {\n'
                         f'    "binary-ly/signari" = {json.dumps(str(plugin_dir))}\n  }}\n}}\n')
    env = {key: os.environ[key] for key in ("PATH", "TMPDIR", "GOMAXPROCS") if key in os.environ}
    env.update(HOME=str(directory), CHECKPOINT_DISABLE="1", TF_IN_AUTOMATION="1",
               TF_CLI_CONFIG_FILE=str(overrides), TF_VAR_org_id=org,
               SIGNARI_ADMIN_ENDPOINT=ENDPOINT, SIGNARI_ADMIN_CA_FILE=ca,
               SIGNARI_ADMIN_TOKEN=os.environ["SIGNARI_GUIDE_TOKEN"], NO_PROXY="127.0.0.1")

    def run(step, *args, expect=0):
        # A plan and the state can contain one-time secrets. Keep all CLI
        # output private, including diagnostics from a failing provider.
        result = subprocess.run([cli, *args], cwd=directory, env=env, timeout=80,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        check(result.returncode == expect, f"{step} exited {result.returncode}, expected {expect}")
        return result.stdout + result.stderr

    def request(path, *, edit=None, tag=None, status=200, bearer=token):
        for attempt in range(4):
            conn = HTTPSConnection("127.0.0.1", 18548, context=trust, timeout=10)
            try:
                headers = {"Authorization": "Bearer " + bearer}
                if edit is not None:
                    headers.update({"Content-Type": "application/json", "If-Match": tag})
                conn.request("PATCH" if edit else "GET", "/admin/" + path,
                             json.dumps(edit) if edit else None, headers)
                response = conn.getresponse()
                data = response.read()
                if response.status == 429 and attempt < 3:
                    time.sleep(1)
                    continue
                check(response.status == status, f"Admin API returned {response.status}, expected {status}")
                return json.loads(data), response.getheader("ETag")
            finally:
                conn.close()

    def plan(step, changes=True, destroy=False):
        run(step, "plan", "-no-color", "-parallelism=2", "-input=false", "-detailed-exitcode",
            "-out=reviewed.plan", *(["-destroy"] if destroy else []), expect=2 if changes else 0)

    def apply(step, stale=False):
        output = run(step, "apply", "-no-color", "-parallelism=2", "-input=false",
                     "reviewed.plan", expect=1 if stale else 0)
        if stale:
            check(b"configuration changed since" in output, "expected a specific version conflict")

    def state():
        # Read the test workspace's local state only. Never print it.
        raw = json.loads((directory / "terraform.tfstate").read_text())
        return {r["type"] + "." + r["name"]: r["instances"][0]["attributes"]
                for r in raw["resources"] if r["instances"]}

    guide = (SOURCE / "examples/getting-started/main.tf").read_text()
    main = directory / "main.tf"
    main.write_text(guide)
    run("format", "fmt", "-check")
    run("validate", "validate", "-no-color")
    plan("first plan")
    request("clients/guide-web", status=404)
    apply("first apply")
    plan("unchanged plan", changes=False)
    first = state()
    check(set(first) == {"signari_client.web", "signari_group.engineering", "signari_user.ada",
                         "signari_group_member.ada_engineering"}, "unexpected guide state")
    client = first["signari_client.web"]
    check(client["client_secret"], "missing client secret")
    group = "groups/" + str(UUID(first["signari_group.engineering"]["id"]))
    user = str(UUID(first["signari_user.ada"]["id"]))
    members, _ = request(group + "/members")
    check([m["id"] for m in members["members"]] == [user], "unexpected group membership")
    original, _ = request("clients/guide-web")
    check(original["display_name"] == "Web application", "wrong application name")
    print("Provider guide created the application, group, user and membership", flush=True)

    main.write_text(guide.replace('"Engineering"', '"Platform"'))
    plan("plan before another writer")
    _, tag = request(group)
    request(group, edit={"display_name": "Outside edit"}, tag=tag)
    apply("stale plan", stale=True)
    check(request(group)[0]["display_name"] == "Outside edit", "overwrote an outside change")
    print("Saved plan refused after another administrator edited the group", flush=True)

    main.write_text(main.read_text().replace('"Web application"', '"Portal"'))
    plan("review two edits")
    apply("two edits")
    plan("updated plan", changes=False)
    changed, _ = request("clients/guide-web")
    check(changed["display_name"] == "Portal" and changed["created_at"] == original["created_at"],
          "application was not renamed in place")
    check(state()["signari_client.web"]["client_secret"] == client["client_secret"],
          "the update lost the client secret")
    check(request(group)[0]["display_name"] == "Platform", "group was not updated")
    print("Two reviewed edits preserved the application and secret", flush=True)
    plan("destroy plan", destroy=True)
    apply("destroy")
    check(not state(), "objects left in state")
    request("clients/guide-web", status=404)
    request(group, status=404)
    request("users/" + user, status=404)
    print("Guide resources removed and verified through the API", flush=True)

    # These separate examples need permission to manage files and tokens.
    env["SIGNARI_ADMIN_TOKEN"] = token
    prefix = guide.split('resource "signari_client"', 1)[0]
    config = prefix + """resource "signari_organization_configuration" "example" {
  org_id   = var.org_id
  document = file("${path.module}/signari.yaml")
}
"""
    main.write_text(config)
    document = directory / "signari.yaml"
    document.write_text((SOURCE.parent / "interop/config-guide.yaml").read_text())
    plan("existing file preview")
    apply("adopt existing file")
    plan("unchanged file", changes=False)
    groups, _ = request("groups")
    release = "groups/" + str(UUID(next(g["id"] for g in groups["groups"] if g["name"] == "release-team")))
    document.write_text(document.read_text().replace("Release team", "Release operations"))
    plan("preview changed file")
    _, tag = request(release)
    request(release, edit={"display_name": "Another administrator"}, tag=tag)
    apply("stale configuration plan", stale=True)
    check(request(release)[0]["display_name"] == "Another administrator", "stale file was applied")
    # Force another write from our own saved plan before the file.
    # Its version must count towards If-Match without changing planned_at.
    main.write_text(config.replace('  document =', '  depends_on = [signari_group.before_file]\n  document =') + """
resource "signari_group" "before_file" {
  name   = "before-file"
  org_id = var.org_id
}
""")
    plan("fresh file preview")
    apply("fresh configuration plan")
    check(request(release)[0]["display_name"] == "Release operations", "failed to update group from file")
    plan("after file update", changes=False)
    earlier = str(UUID(state()["signari_group.before_file"]["id"]))
    request("groups/" + earlier)
    plan("forget file", destroy=True)
    apply("forget file")
    request("groups/" + earlier, status=404)
    check(not state() and request(release)[0]["display_name"] == "Release operations", "destroy pruned the file")
    print("File preview, stale replay, ordered group and file writes and non-pruning destroy passed", flush=True)

    main.write_text(prefix + """resource "signari_admin_token" "reader" {
  name         = "guide-reader"
  org_id       = var.org_id
  scopes       = ["groups:read"]
  expires_in_s = 3600
}
""")
    plan("plan delegation")
    apply("mint delegated token")
    plan("unchanged token", changes=False)
    reader = state()["signari_admin_token.reader"]["secret"]
    request("groups", bearer=reader)
    request("users", bearer=reader, status=403)
    plan("plan revocation", destroy=True)
    _, tag = request(release)
    request(release, edit={"display_name": "Release team"}, tag=tag)
    apply("stale revocation", stale=True)
    request("groups", bearer=reader)
    plan("review revocation", destroy=True)
    apply("revoke")
    check(not state(), "token remained in state")
    request("groups", status=401, bearer=reader)
    print("Token scope and conditional revocation passed", flush=True)


if __name__ == "__main__":
    os.umask(0o077)
    work = Path(sys.argv[1]).resolve()
    check(work.parent == Path(os.environ["RUNNER_TEMP"]).resolve() and
          work.name.startswith("signari-config."), "expected a private configuration fixture")
    with tempfile.TemporaryDirectory(dir=work) as tmp:
        exercise(Path(tmp), str(Path(sys.argv[2]).resolve()), work / "override")
