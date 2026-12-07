"""File: services/identity/ops/school_admin_dev_signed_login.py
Purpose: Qualify only the pilot's three synthetic users over real DEV HTTPS.
Related: identity_bff/oidc.py, render_school_admin_dev_realm.py and S03 PR389.

Run under the dedicated nonroot DEV test operator, using the staged BFF
environment. A successful receipt contains opaque subjects in protected local
custody. It grants neither school access nor evidence of adult declaration.
"""

import argparse
from datetime import datetime, timezone
import hashlib
from html.parser import HTMLParser
from http.cookiejar import CookieJar
import json
import os
from pathlib import Path
import secrets
import socket
import stat
import sys
from types import ModuleType
from urllib.error import HTTPError
from urllib.parse import parse_qs, urlencode, urlsplit
from urllib.request import (
    build_opener, HTTPCookieProcessor, HTTPRedirectHandler, ProxyHandler, Request,
)
from uuid import UUID


# Section: Exact DEV realm, callback, synthetic accounts and product verifier.
HOST = "truexdevelopment"
ISSUER_HOST = HOST + ".tail52e570.ts.net"
ISSUER_PATH = "/realms/omnilyzer-school-admin-dev"
ISSUER = "https://" + ISSUER_HOST + ISSUER_PATH
CLIENT = "sumlaude-school-admin-dev"
CALLBACK = "https://school-admin-dev.localhost:18444/auth/callback"
ACCOUNTS = {role: "m01-school-admin-" + role + "-20261204"
            for role in ("author", "reviewer", "unbound")}
JWKS_SHA = "0da303edc833e34cef3e33f902f27c538b130a4185d35e2356bfff4b3cc429ca"
PRODUCT_VERIFIER_SHA = "0a37989b4e8d6e77d16f0a27b85be9515eea37001c305d7bd3cb46f140a6a698"
MAX_RESPONSE = 1024 * 1024


class Stop(RuntimeError):
    """Publicly writable error text is fixed and carries no provider data."""


def require(condition, message):
    """Stop without displaying the underlying HTTP response or credentials."""
    if not condition:
        raise Stop(message)


def protected_directory(path):
    """Accept credentials and receipts only in the active operator's private directory."""
    meta = path.lstat()
    require(stat.S_ISDIR(meta.st_mode) and meta.st_uid == os.getuid()
            and stat.S_IMODE(meta.st_mode) == 0o700, "Private operator directory required")


def read_inputs(path):
    """Read three distinct expected provider IDs and credentials without echoing them."""
    protected_directory(path.parent)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        meta = os.fstat(stream.fileno())
        require(stat.S_ISREG(meta.st_mode) and meta.st_uid == os.getuid()
                and meta.st_nlink == 1 and stat.S_IMODE(meta.st_mode) == 0o600,
                "Private operator input file required")
        data = stream.read(16385)
    require(len(data) <= 16384, "Operator input exceeds size limit")
    inputs = json.loads(data)
    require(isinstance(inputs, dict) and set(inputs) == {"client_secret", "accounts"},
            "Invalid test credential input")
    accounts = inputs["accounts"]
    require(isinstance(accounts, dict) and set(accounts) == set(ACCOUNTS),
            "Exactly the three named synthetic accounts are required")
    require(isinstance(inputs["client_secret"], str) and 24 <= len(inputs["client_secret"]) <= 256,
            "Confidential client credential required")
    for value in accounts.values():
        require(isinstance(value, dict) and set(value) == {"subject", "password"}
                and isinstance(value["subject"], str) and str(UUID(value["subject"])) == value["subject"]
                and isinstance(value["password"], str) and 24 <= len(value["password"]) <= 256,
                "Invalid synthetic account input")
    require(len({row["subject"] for row in accounts.values()}) == len(ACCOUNTS)
            and len({row["password"] for row in accounts.values()}) == len(ACCOUNTS),
            "Synthetic accounts must have distinct provider IDs and passwords")
    return inputs


def product_client(secret):
    """Load the exact staged BFF implementation without configuring any database."""
    source = Path(__file__).resolve().parents[1]
    code = source / "identity_bff" / "oidc.py"
    data = code.read_bytes()
    require(hashlib.sha256(data).hexdigest() == PRODUCT_VERIFIER_SHA,
            "Product OIDC verifier differs from reviewed source")
    from django.conf import settings
    settings.configure(OIDC_ISSUER=ISSUER, OIDC_CLIENT_ID=CLIENT,
                       OIDC_CLIENT_SECRET=secret, OIDC_REDIRECT_URI=CALLBACK,
                       CANONICAL_AUTH_ENABLED=False)
    oidc = ModuleType("m01_reviewed_product_oidc")
    exec(compile(data, str(code), "exec"), vars(oidc))
    fetch = oidc.jwks

    def pinned_jwks(force=False):
        """Pin every key set that the unchanged validator actually consumes."""
        response = fetch(force)
        keys = sorted(response["keys"], key=lambda row: row["kid"])
        current = hashlib.sha256(json.dumps(keys, sort_keys=True, separators=(",", ":")).encode())
        require(current.hexdigest() == JWKS_SHA, "Pilot signing keys differ from verified HTTPS receipt")
        return response

    oidc.jwks = pinned_jwks
    oidc.jwks()
    return oidc


# Section: Bounded browser-form transport. Follow no network redirects.
class NoRedirect(HTTPRedirectHandler):
    """Expose a redirect response to the caller for exact URI validation."""
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        """Never resend an authorization code or password to a redirect."""
        return None


class LoginForm(HTMLParser):
    """Collect only the reviewed Keycloak username/password form action."""
    def __init__(self):
        super().__init__()
        self.actions = []

    def handle_starttag(self, tag, attributes):
        """Capture action from exactly one POST form with the Keycloak login ID."""
        values = dict(attributes)
        if tag == "form" and values.get("id") == "kc-form-login":
            require(values.get("method", "").lower() == "post", "Unexpected login form method")
            self.actions.append(values.get("action"))


def login_action(document):
    """Bind the password POST to the exact live realm's authentication action."""
    parser = LoginForm()
    parser.feed(document)
    require(len(parser.actions) == 1 and isinstance(parser.actions[0], str),
            "Expected Keycloak login form absent")
    url = urlsplit(parser.actions[0])
    require((url.scheme, url.netloc, url.path, url.fragment)
            == ("https", ISSUER_HOST, ISSUER_PATH + "/login-actions/authenticate", ""),
            "Login form action outside the pilot realm")
    query = parse_qs(url.query)
    require(query.get("client_id") == [CLIENT]
            and all(len(query.get(k, [])) == 1 for k in ("session_code", "execution", "tab_id")),
            "Login form transaction does not match the pilot client")
    return url.geturl()


def callback_code(location, expected_state):
    """Accept only a one-time code bound to this transaction and fixed callback."""
    url = urlsplit(location or "")
    require(url._replace(query="").geturl() == CALLBACK, "Unexpected authorization callback")
    params = parse_qs(url.query)
    codes, states = params.get("code", []), params.get("state", [])
    require("error" not in params and len(codes) == len(states) == 1
            and secrets.compare_digest(states[0], expected_state)
            and params.get("iss", [ISSUER]) == [ISSUER], "Invalid authorization callback evidence")
    return codes[0]


def page(opener, url, form=None):
    """Read bounded HTML or redirect headers using a dedicated cookie jar."""
    data = urlencode(form).encode() if form is not None else None
    req = Request(url, data=data, headers={"Accept": "text/html", "User-Agent": "Omnilyzer-DEV-OIDC/1.0"})
    try:
        response = opener.open(req, timeout=10)
    except HTTPError as error:
        response = error
    with response:
        body = response.read(MAX_RESPONSE + 1)
        require(len(body) <= MAX_RESPONSE, "Keycloak page exceeds size limit")
        return response.code, response.headers.get("Location"), body.decode("utf-8")


def login(oidc, role, entry):
    """Run standard Authorization Code with PKCE and validate one signed subject."""
    verifier, challenge = oidc.pkce()
    state, nonce = secrets.token_hex(24), secrets.token_hex(24)
    opener = build_opener(ProxyHandler({}), HTTPCookieProcessor(CookieJar()), NoRedirect())
    status, _, html = page(opener, oidc.authorize(state, nonce, challenge))
    require(status == 200, "Pilot login form is unavailable")
    status, location, _ = page(opener, login_action(html), {
        "username": ACCOUNTS[role], "password": entry["password"], "credentialId": "",
    })
    require(status in (302, 303), "Synthetic login did not complete")
    tokens = oidc.exchange(callback_code(location, state), verifier)
    try:
        result = oidc.verify_id(tokens.get("id_token"), tokens.get("access_token"), nonce=nonce)
        require(result == {"issuer": ISSUER, "sub": entry["subject"]},
                "Signed subject differs from the expected imported account")
    finally:
        require(oidc.revoke_provider(tokens.get("refresh_token")),
                "Synthetic refresh-token revocation failed")
    return {"issuer": result["issuer"], "subject": result["sub"], "role": role,
            "verified_at_utc": datetime.now(timezone.utc).isoformat()}


def write_receipt(path, data):
    """Write the full opaque subjects for later S03 custody and print only a digest."""
    encoded = (json.dumps(data, sort_keys=True, indent=2) + "\n").encode()
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(fd, "wb") as stream:
            os.fchmod(stream.fileno(), 0o600)
            stream.write(encoded)
            stream.flush()
            os.fsync(stream.fileno())
        folder = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(folder)
        finally:
            os.close(folder)
    except BaseException:
        path.unlink(missing_ok=True)
        raise
    return hashlib.sha256(encoded).hexdigest()


def main():
    """Run only on the reviewed host and produce one three-subject receipt."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--inputs", required=True, type=Path)
    parser.add_argument("--receipt", required=True, type=Path)
    args = parser.parse_args()
    try:
        require(socket.gethostname().split(".")[0] == HOST and os.getuid() == os.geteuid() == 1000,
                "Requires the nonroot test operator on truexdevelopment")
        require(sys.flags.isolated, "Run the test interpreter with -I")
        require(not any(os.environ.get(key) for key in os.environ
                        if key.lower().endswith("_proxy") or key in (
                            "SSL_CERT_FILE", "SSL_CERT_DIR", "SSLKEYLOGFILE", "DJANGO_SETTINGS_MODULE")),
                "Use the clean test environment")
        inputs = read_inputs(args.inputs)
        protected_directory(args.receipt.parent)
        require(not os.path.lexists(args.receipt), "Protected receipt already exists")
        oidc = product_client(inputs["client_secret"])
        principals = [login(oidc, role, inputs["accounts"][role]) for role in ACCOUNTS]
        result = write_receipt(args.receipt, {"client": CLIENT, "jwks_sha256": JWKS_SHA,
                              "scope": "synthetic signed DEV identity only",
                              "product_verifier_sha256": PRODUCT_VERIFIER_SHA,
                              "principals": principals})
    except Stop as error:
        print("M01_SIGNED_DEV_PILOT_HOLD: " + str(error), file=sys.stderr)
        return 1
    except Exception:
        print("M01_SIGNED_DEV_PILOT_HOLD: protected login verification failed", file=sys.stderr)
        return 1
    print("M01_SIGNED_DEV_PILOT_PASS identities=3")
    print("protected_receipt_sha256=" + result)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
