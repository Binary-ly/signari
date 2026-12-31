"""Exercise the checked-in Admin API examples as a new local consumer.

Never execute a Markdown block. Compare the guide to fixed programs and
run those files against a loopback fixture using test-only credentials.
"""
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

ROOT = Path(__file__).resolve().parents[1]
EXAMPLES = ROOT / "sdk" / "examples"
GROUP = "00000000-0000-4000-8000-000000000001"
TOKEN = secrets.token_hex(16)
INSTALL = (
    ("go", "mod", "init", "example.com/group-editor"),
    ("go", "mod", "edit", "-require=signari.dev/sdk/go@v0.0.0",
     "-replace=signari.dev/sdk/go=../signari/sdk/go"),
    ("npm", "init", "-y"),
    ("npm", "install", "--install-links=false", "../signari/sdk/typescript"),
)


def require(ok, detail):
    if not ok:
        raise RuntimeError(detail)


def check_guide():
    sdk = (ROOT / "docs/sdk.md").read_text()
    admin = (ROOT / "docs/admin-api.md").read_text()
    for language, name, page in (("go", "rename.go", sdk), ("ts", "rename.mts", sdk),
                                 ("sh", "disable.sh", admin)):
        block = "```" + language + "\n" + (EXAMPLES / name).read_text() + "```"
        require(page.count(block) == 1, "guide differs from " + name)
    for cmd in INSTALL:
        require("\n" + " ".join(cmd) + "\n" in sdk, "installation command drifted")


class Groups(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def reply(self, status, fields):
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        if self.command == "GET":
            for tag in self.server.tags:
                self.send_header("ETag", tag)
        self.end_headers()
        self.wfile.write(json.dumps(fields).encode())

    def valid(self):
        self.server.calls.append(self.command)
        if self.path != self.server.path or self.headers.get("Authorization") != "Bearer " + TOKEN:
            self.reply(401, {"error": "unexpected_request"})
            return False
        return True

    def do_GET(self):
        if self.valid():
            self.reply(200, {"id": GROUP, "display_name": "Engineering"})

    def do_PATCH(self):
        if not self.valid():
            return
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        if (self.headers.get_all("If-Match") != ['"417"'] or
                self.headers.get_content_type() != "application/json" or body != self.server.patch):
            self.reply(400, {"error": "unexpected_patch"})
        elif self.server.stale:
            self.reply(412, {"error": "precondition_failed", "expected_version": 417,
                             "current_version": 419})
        else:
            self.server.committed += 1
            self.reply(200, {"id": GROUP, "config_version": 418})


def run(app, env, server, name, cmd, tags, stale=False):
    shell = name == "curl"
    server.path = "/admin/clients/wiki" if shell else "/admin/groups/" + GROUP
    server.patch = {"enabled": False} if shell else {"display_name": "Platform"}
    server.tags, server.stale = tags, stale
    server.calls, server.committed = [], 0
    result = subprocess.run(cmd, cwd=app, env=env, capture_output=True, timeout=30, text=True)
    output = result.stdout + result.stderr
    valid = tags == ['"417"']
    success = valid and not stale
    label = f"{name}, tags={tags}, stale={stale}"
    require(TOKEN not in output, label + " exposed the token")
    require(server.calls == (["GET", "PATCH"] if valid else ["GET"]), label + " wrong requests")
    require(server.committed == int(success), label + " wrong number of changes")
    require((result.returncode == 0) == success, label + " wrong exit status")
    if stale:
        require(("precondition_failed" if shell else "configuration changed") in output,
                label + " lost the conflict")
    if not shell:
        require(("Renamed the group to Platform." in output) == success, label + " wrong message")


def main():
    check_guide()
    with tempfile.TemporaryDirectory() as tmp, HTTPServer(("127.0.0.1", 0), Groups) as server:
        parent = Path(tmp)
        (parent / "signari").symlink_to(ROOT, target_is_directory=True)
        app = parent / "group-editor"
        app.mkdir()
        env = dict(os.environ, GOWORK="off", GOPROXY="off", NO_PROXY="127.0.0.1",
                   no_proxy="127.0.0.1", npm_config_offline="true", npm_config_audit="false",
                   npm_config_fund="false", npm_config_ignore_scripts="true",
                   npm_config_cache=str(parent / "npm-cache"))
        for cmd in INSTALL:
            subprocess.run(cmd, cwd=app, env=env, check=True, timeout=45, stdout=subprocess.DEVNULL)
        for name in ("rename.go", "rename.mts", "disable.sh"):
            shutil.copyfile(EXAMPLES / name, app / name)
        subprocess.run(["go", "build", "-o", "rename", "rename.go"], cwd=app, env=env,
                       check=True, timeout=120)
        env.update(GROUP_ID=GROUP, TOKEN=TOKEN, GROUP_TOKEN=TOKEN,
                   SIGNARI_ADMIN_URL="http://127.0.0.1:" + str(server.server_port))
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            for name, cmd in [("Go", ["./rename"]), ("TypeScript", ["node", "rename.mts"]),
                              ("curl", ["sh", "disable.sh"])]:
                for tags in (['"417"'], [], ['W/"417"'], ['"417x"'], ['"417"', '"418"']):
                    run(app, env, server, name, cmd, tags)
                run(app, env, server, name, cmd, ['"417"'], stale=True)
                print(name + " passed a write, a conflict and four refused versions")
        finally:
            server.shutdown()
            worker.join()


if __name__ == "__main__":
    main()
