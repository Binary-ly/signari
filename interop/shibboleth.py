"""Exercise the disposable Shibboleth test with a cookie jar and an ECP client."""

import base64
import http.cookiejar
import json
import re
import ssl
import sys
import time
import xml.etree.ElementTree as ET
from html.parser import HTMLParser
from pathlib import Path
from urllib.error import HTTPError
from urllib.parse import parse_qs, urlencode, urljoin, urlsplit
from urllib.request import (build_opener, HTTPCookieProcessor, HTTPRedirectHandler,
                            HTTPSHandler, ProxyHandler, Request)
from xml.sax.saxutils import escape

if not __debug__:
    sys.exit("Run the test with assertions enabled")
user, idp, sp, mode = sys.argv[1:]
target = sp + "/private.txt"
ctx = ssl.create_default_context(cafile="ca.pem")


class StopRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


class Login(HTMLParser):
    def __init__(self):
        super().__init__()
        self.in_form = False
        self.fields = {}

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "form":
            self.in_form = a.get("action") == "/login"
        if self.in_form and tag == "input" and a.get("name"):
            self.fields[a["name"]] = a.get("value", "")

    def handle_endtag(self, tag):
        if tag == "form":
            self.in_form = False


def browser():
    return build_opener(ProxyHandler({}), StopRedirect(), HTTPSHandler(context=ctx),
                        HTTPCookieProcessor(http.cookiejar.CookieJar()))


def send(client, req):
    try:
        answer = client.open(req, timeout=12)
    except HTTPError as err:
        answer = err
    with answer:
        return answer.code, answer.headers.get("Location"), answer.read(1024 * 1024)


def visit(client, url, form=None):
    path = urlsplit(url)
    assert path.scheme == "https" and "https://" + path.netloc in (sp, idp)
    if form is not None:
        assert url == idp + "/login"
        req = Request(url, urlencode(form).encode(), {"Origin": idp})
    else:
        req = Request(url)
    status, location, body = send(client, req)
    if 300 <= status < 400:
        assert status in (302, 303) and location
        return urljoin(url, location), None
    assert status == 200, (path.path, status)
    return None, body


def login_page(client):
    url = target
    artifact = None
    for _ in range(10):
        if url.startswith(idp + "/saml/sso?") and "SAMLart" in parse_qs(urlsplit(url).query):
            artifact = url
        url, body = visit(client, url)
        if url is None:
            assert artifact and b"private-ok" not in body
            login = Login()
            login.feed(body.decode())
            assert "password" in login.fields and login.fields.get("authz")
            return artifact, login.fields
    raise AssertionError("no sign-in form")


client = browser()
original, fields = login_page(client)
fields.update(username="alex@example.test", password=Path("password").read_text().strip())
url, _ = visit(client, idp + "/login", fields)
acs = None
for _ in range(10):
    if url.startswith(sp + "/Shibboleth.sso/SAML2/Artifact?"):
        assert "SAMLart" in parse_qs(urlsplit(url).query)
        acs = url
    current = url
    url, body = visit(client, current)
    if url is None:
        assert acs and current == target and body == b"private-ok\n"
        break
else:
    raise AssertionError("no protected resource")
assert visit(client, target) == (None, b"private-ok\n")
print("Protected resource and session reuse passed")
status, redirect, body = send(browser(), original)
assert status == 400 and not redirect and b"private-ok" not in body
print("Signari refused a repeated request artifact")
replay = browser()
status, redirect, body = send(replay, acs)
assert status in (400, 403, 500) and not redirect and b"private-ok" not in body
assert send(replay, target)[0] == 302
print("Shibboleth refused a repeated response artifact", status)

if mode == "logout":
    # Ask the application to end the session. Both messages must travel
    # by artifact. A local sign-out at the SP alone cannot pass this check.
    url, _ = visit(client, sp + "/Shibboleth.sso/Logout")
    assert url.startswith(idp + "/saml/slo?") and "SAMLart" in parse_qs(urlsplit(url).query)
    url, _ = visit(client, url)
    assert url.startswith(sp + "/Shibboleth.sso/SLO/Artifact?")
    assert "SAMLart" in parse_qs(urlsplit(url).query)
    url, body = visit(client, url)
    assert url is None and b"global logout" in body.lower() and b"complete" in body.lower()
    login_page(client)
    print("Application sign-out by artifact and fresh sign-in challenge passed")
    sys.exit(0)

admin = "https://127.0.0.1:9444/admin/users/" + user + "/sessions"
auth = "Bearer " + Path("admin.token").read_text().strip()
req = Request(admin, headers={"Authorization": auth}, method="DELETE")
status, location, body = send(browser(), req)
assert status == 200 and location is None and json.loads(body)["sessions_ended"] == 1, status
for _ in range(80):
    if "POST /Shibboleth.sso/SLO/SOAP 200" in Path("access.log").read_text():
        break
    time.sleep(.25)
else:
    raise AssertionError("no successful SOAP logout")
login_page(client)
print("Administrative revocation, SOAP logout and fresh sign-in challenge passed")
if mode == "metadata":
    sys.exit(0)

# A second, independent client takes a signed PAOS request to Signari.
paos = "urn:liberty:paos:2003-08"
ecp = "urn:oasis:names:tc:SAML:2.0:profiles:SSO:ecp"
soap = "http://schemas.xmlsoap.org/soap/envelope/"
accept = "application/vnd.paos+xml"
ec = browser()
req = Request(target, headers={"Accept": accept, "PAOS": f'ver="{paos}";"{ecp}"'})
status, location, body = send(ec, req)
assert status == 200 and not location and b"private-ok" not in body, status
envelope = ET.fromstring(body)
header = envelope.find(f"{{{soap}}}Header")
endpoint = header.find(f"{{{paos}}}Request").attrib["responseConsumerURL"]
assert endpoint == sp + "/Shibboleth.sso/SAML2/ECP"
relay = header.find(f"{{{ecp}}}RelayState")
assert relay is not None and relay.text


# Remove the receiver-specific header without serialising the signed body again.
def strip_header(xml):
    clean, n = re.subn(rb"<([\w.-]+:)?Header\b[^>]*>.*?</\1Header>", b"", xml, flags=re.S)
    assert n == 1
    return clean


request_body = strip_header(body)
post = Request(idp + "/saml/ecp", request_body, {"Content-Type": "text/xml"})
assert send(browser(), post)[0] == 401
credentials = "alex@example.test:" + Path("password").read_text().strip()
post.add_header("Authorization", "Basic " + base64.b64encode(credentials.encode()).decode())
status, location, response = send(browser(), post)
assert status == 200 and not location, status
answer = ET.fromstring(response).find(f"{{{soap}}}Header/{{{ecp}}}Response")
assert answer.attrib["AssertionConsumerServiceURL"] == endpoint
assert b"SessionIndex=" not in response
paos_header = (f'<soap11:Header><paos:Response xmlns:paos="{paos}" soap11:mustUnderstand="1" '
               f'soap11:actor="http://schemas.xmlsoap.org/soap/actor/next"/>'
               f'<ecp:RelayState soap11:mustUnderstand="1" soap11:actor="http://schemas.xmlsoap.org/soap/actor/next">'
               f'{escape(relay.text)}</ecp:RelayState></soap11:Header>')
reply = strip_header(response).replace(b"<soap11:Body>", paos_header.encode() + b"<soap11:Body>", 1)
status, location, _ = send(ec, Request(endpoint, reply, {"Content-Type": accept}))
assert status in (302, 303) and urljoin(endpoint, location) == target, status
assert visit(ec, target) == (None, b"private-ok\n")
print("ECP credential challenge, matching destination and protected response passed")
