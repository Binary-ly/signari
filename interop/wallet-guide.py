"""Match test arguments to a guide command without executing Markdown."""
from pathlib import Path
import re, shlex, sys
expected = ["signari", *sys.argv[1:]]
verifier = expected[1] == "idp"
page = "wallet-sign-in.md" if verifier else "oid4vci.md"
source = (Path("docs") / page).read_text().replace("\\\n", " ")
substitutions = {"-org": "<org>" if verifier else "<uuid>", "-request": "<id>",
                 "-credential": "<id>", "-credential-issuer": "https://id.example.com"}
if verifier:
    substitutions.update({"-client-key-file": "verifier.key", "-client-cert-file": "verifier-chain.pem",
                          "-issuer": "https://id.example.com", "-wallet-url": "https://wallet.example.com/present",
                          "-subject": "https://id.example.com|<subject>", "-email": "member@example.com"})
elif "-email" in expected and expected[expected.index("-email") + 1] == "linked@example.test":
    substitutions["-email"] = "holder@example.com"
for flag, placeholder in substitutions.items():
    if flag in expected:
        expected[expected.index(flag) + 1] = placeholder
# These two URLs belong to the disposable second issuer and wallet.
if "-redirect" in expected and expected[expected.index("-redirect") + 1] == "https://127.0.0.1:8766/issued":
    expected[expected.index("-redirect") + 1] = "https://wallet.example.com/issued"
blocks = re.findall(r"^```sh\n(.*?)^```", source, re.M | re.S)
if not any(shlex.split(line, comments=True) == expected
           for block in blocks for line in block.splitlines() if line.startswith("signari ")):
    raise SystemExit("Wallet guide has no matching example for " + " ".join(expected[:3]))
