"""Drives sign-up, verification, sign-in and a password change like two browsers would.

Runs inside the compose network, where the public host name resolves to caddy.
"""

import http.cookiejar
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

BASE = os.environ["FORSETI_URL"]
KRATOS = f"{BASE}/kratos"
MAIL = "http://mail:1080"
PASSWORD = "Boot-Test-Passw0rd!7"
NEW_PASSWORD = "Boot-Test-Passw0rd!8"


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


class Browser:
    def __init__(self):
        self.jar = http.cookiejar.CookieJar()
        cookies = urllib.request.HTTPCookieProcessor(self.jar)
        self.follow = urllib.request.build_opener(cookies)
        self.manual = urllib.request.build_opener(cookies, NoRedirect)

    def request(self, url, form=None, accept="application/json", follow=False, headers=None):
        data = urllib.parse.urlencode(form).encode() if form else None
        req = urllib.request.Request(url, data, {"Accept": accept, **(headers or {})})
        try:
            res = (self.follow if follow else self.manual).open(req, timeout=20)
        except urllib.error.HTTPError as e:
            res = e
        return res.status, res.read().decode(), res

    def json(self, url, form=None):
        status, body, _ = self.request(url, form)
        try:
            return status, json.loads(body)
        except ValueError:
            fail(f"{url}: {status}, not JSON: {body[:300]}")

    def flow(self, kind):
        """Starts a Kratos flow; returns the submit function for its form."""
        status, flow = self.json(f"{KRATOS}/self-service/{kind}/browser")
        expect(status == 200, f"start {kind} flow: {status} {flow}")
        return flow, self.submitter(flow)

    def submitter(self, flow):
        csrf = next(
            n["attributes"]["value"]
            for n in flow["ui"]["nodes"]
            if n["attributes"].get("name") == "csrf_token"
        )
        return lambda **form: self.json(flow["ui"]["action"], {"csrf_token": csrf, **form})

    def session(self):
        return self.request(f"{KRATOS}/sessions/whoami")[0]


def fail(message):
    print(f"FAIL {message}", file=sys.stderr)
    sys.exit(1)


def expect(ok, message):
    if not ok:
        fail(message)


def ok(message):
    print(f"ok   {message}", flush=True)


def mailed_code(address):
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        for mail in Browser().json(f"{MAIL}/api/messages")[1]:
            if any(to["email"] == address for to in mail["to"]):
                text = Browser().json(f"{MAIL}/api/message/{mail['id']}")[1]["text"]
                if found := re.search(r"\b\d{6}\b", text):
                    return found[0]
        time.sleep(0.5)
    fail(f"no code mailed to {address} within 30 s")


def register(browser, email):
    status, page, res = browser.request(f"{BASE}/registration", accept="text/html", follow=True)
    expect(status == 200 and "flow=" in res.url, f"registration page: {status} {res.url}")
    ok("the registration page renders its flow")

    traits = {"traits.email": email, "traits.name.first": "Boot", "traits.name.last": "Test"}
    _, submit = browser.flow("registration")
    status, flow = submit(method="profile", screen="credential-selection", **traits)
    expect(flow.get("state") == "choose_method", f"profile step: {status} {flow}")
    status, done = browser.submitter(flow)(method="password", password=PASSWORD, **traits)
    expect(status == 200, f"password step: {status} {done}")
    ok("registered")

    shown = [c["flow"]["id"] for c in done["continue_with"] if c["action"] == "show_verification_ui"]
    expect(shown, f"no verification flow after registration: {done['continue_with']}")
    status, flow = browser.json(f"{KRATOS}/self-service/verification/flows?id={shown[0]}")
    expect(status == 200, f"verification flow: {status} {flow}")
    status, flow = browser.submitter(flow)(method="code", code=mailed_code(email))
    expect(flow.get("state") == "passed_challenge", f"verification: {status} {flow}")
    ok("verified with the mailed code")


def sign_in(browser, email, password):
    _, submit = browser.flow("login")
    status, body = submit(method="password", identifier=email, password=password)
    expect(status == 200, f"sign-in: {status} {body}")


def standalone():
    status, doc = Browser().json(f"{BASE}/.well-known/openid-configuration")
    expect(status == 200 and doc["issuer"] == BASE, f"discovery: {status} {doc}")
    ok(f"issuer {doc['issuer']}")


def main(email):
    status, doc = Browser().json(f"{BASE}/hydra/.well-known/openid-configuration")
    expect(status == 200 and doc["issuer"] == f"{BASE}/hydra", f"discovery: {status} {doc}")
    ok(f"issuer {doc['issuer']}")
    for path in ("/kratos/admin/identities", "/kratos/%61dmin/identities"):
        status = Browser().request(BASE + path)[0]
        expect(status == 404, f"{path}: {status}, expected 404")
    ok("the Kratos admin path is a 404")

    a, b = Browser(), Browser()
    register(a, email)
    sign_in(b, email, PASSWORD)
    expect((a.session(), b.session()) == (200, 200), "both browsers should be signed in")
    ok("signed in from a second browser")

    _, submit = a.flow("settings")
    status, body = submit(method="password", password=NEW_PASSWORD)
    expect(status == 200, f"password change: {status} {body}")
    expect(a.session() == 200, "the browser that changed the password lost its session")
    expect(b.session() == 401, "the other browser is still signed in after the password change")
    ok("a password change ends the other session and keeps this one")


if __name__ == "__main__":
    if sys.argv[1] == "standalone":
        standalone()
    else:
        main(sys.argv[1])
