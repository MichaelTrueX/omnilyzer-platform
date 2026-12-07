"""File: services/identity/ops/school_admin_dev_issuer_check.py
Purpose: Verify the two private DEV OIDC issuers and legacy public signing keys.
Related: school_admin_dev_{baseline,realm}.compose.review.yaml, the realm renderer,
    and the M01 school-admin operations guide.

This command reads only OIDC discovery and public JWKS on the fixed loopback
listener. It emits key-set digests and contains no service controls, credentials,
or verification of individual login sessions.
"""

import argparse
import hashlib
import http.client
import json
from pathlib import Path
import re
import socket
import sys


# Section: The exact DEV listener, expected issuer names and bounded payloads.
HOST = "truexdevelopment"
ISSUER_HOST = "truexdevelopment.tail52e570.ts.net"
ORIGIN = "https://" + ISSUER_HOST
ORIGINAL = "omnilyzer-dev"
PILOT = "omnilyzer-school-admin-dev"
MAX_BODY = 1024 * 1024


def require(condition, message):
    """Fail with a fixed reason and never echo service response bodies."""
    if not condition:
        raise ValueError(message)


def request_json(path, *, allow_absent=False):
    """Read a public document using the expected proxy headers on loopback."""
    connection = http.client.HTTPConnection("127.0.0.1", 18080, timeout=5)
    try:
        connection.request("GET", path, headers={
            "Accept": "application/json",
            "Host": ISSUER_HOST,
            "X-Forwarded-Host": ISSUER_HOST,
            "X-Forwarded-Proto": "https",
            "X-Forwarded-Port": "443",
        })
        response = connection.getresponse()
        if allow_absent and response.status == 404:
            return None
        require(response.status == 200, "Unexpected OIDC endpoint status")
        payload = response.read(MAX_BODY + 1)
    finally:
        connection.close()
    require(len(payload) <= MAX_BODY, "Oversized OIDC response")
    document = json.loads(payload)
    require(isinstance(document, dict), "OIDC response must be an object")
    return document


def keyset_fingerprint(document):
    """Hash public JWKs in a stable order and require an RS256 signing key."""
    keys = document.get("keys")
    require(isinstance(keys, list) and 0 < len(keys) <= 64, "Unexpected number of public JWKs")
    require(all(isinstance(k, dict) and isinstance(k.get("kid"), str) and k["kid"]
                and not k.keys() & {"d", "p", "q", "dp", "dq", "qi", "oth", "k"}
                for k in keys), "Invalid or non-public JWK")
    require(len({k["kid"] for k in keys}) == len(keys), "Duplicate key identifier")
    require(any(k.get("kty") == "RSA" and k.get("alg") == "RS256" and k.get("use") == "sig"
                and isinstance(k.get("e"), str) and isinstance(k.get("n"), str)
                and k["e"] and k["n"] for k in keys), "No public RS256 signing key")
    ordered = sorted(keys, key=lambda k: k["kid"])
    return hashlib.sha256(json.dumps(ordered, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def realm_evidence(realm, *, allow_absent=False):
    """Validate the exact issuer and endpoints before reading its public keys."""
    path = "/realms/" + realm
    discovery = request_json(path + "/.well-known/openid-configuration", allow_absent=allow_absent)
    if discovery is None:
        return None
    issuer = ORIGIN + path
    suffix = "/protocol/openid-connect"
    fields = {
        "issuer": issuer,
        "authorization_endpoint": issuer + suffix + "/auth",
        "token_endpoint": issuer + suffix + "/token",
        "jwks_uri": issuer + suffix + "/certs",
        "revocation_endpoint": issuer + suffix + "/revoke",
    }
    require(all(discovery.get(name) == value for name, value in fields.items()),
            "Issuer or discovery endpoint mismatch")
    methods = discovery.get("code_challenge_methods_supported")
    require(isinstance(methods, list) and all(isinstance(method, str) for method in methods)
            and "S256" in methods, "Issuer does not advertise S256")
    return {"issuer": issuer, "jwks_sha256": keyset_fingerprint(request_json(path + suffix + "/certs"))}


def baseline_evidence():
    """Record existing public keys and require the requested pilot realm absent."""
    original = realm_evidence(ORIGINAL)
    require(realm_evidence(PILOT, allow_absent=True) is None,
            "Pilot realm already exists; reconcile before any import")
    return {"host": HOST, "original": original, "pilot_absent": True}


def verify_pilot(baseline):
    """Verify that the pilot exists and the previous original key set is intact."""
    require(isinstance(baseline, dict) and baseline.get("host") == HOST
            and baseline.get("pilot_absent") is True, "Invalid baseline receipt")
    old = baseline.get("original")
    require(isinstance(old, dict) and old.get("issuer") == ORIGIN + "/realms/" + ORIGINAL
            and isinstance(old.get("jwks_sha256"), str)
            and re.fullmatch("[a-f0-9]{64}", old["jwks_sha256"]), "Invalid baseline prior issuer or keys")
    original = realm_evidence(ORIGINAL)
    require(original == old, "Existing realm public key set changed")
    pilot = realm_evidence(PILOT)
    return {"host": HOST, "original": original, "pilot": pilot, "original_keys_preserved": True}


def main():
    """Report read-only evidence or an actionable, sanitized hold."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("phase", choices=("baseline", "verify"))
    parser.add_argument("--baseline", type=Path)
    args = parser.parse_args()
    if (args.phase == "verify") != (args.baseline is not None):
        parser.error("--baseline is required only for verify")
    try:
        require(socket.gethostname().split(".")[0] == HOST, "Unexpected host")
        if args.phase == "baseline":
            evidence = baseline_evidence()
        else:
            with args.baseline.open("rb") as stream:
                raw = stream.read(65537)
            require(len(raw) <= 65536, "Oversized baseline receipt")
            evidence = verify_pilot(json.loads(raw))
    except (OSError, http.client.HTTPException):
        print("M01_DEV_ISSUER_CHECK_HOLD: local discovery unavailable", file=sys.stderr)
        return 1
    except (UnicodeError, json.JSONDecodeError):
        print("M01_DEV_ISSUER_CHECK_HOLD: invalid JSON response or receipt", file=sys.stderr)
        return 1
    except ValueError as error:
        print("M01_DEV_ISSUER_CHECK_HOLD: " + str(error), file=sys.stderr)
        return 1
    print(json.dumps(evidence, sort_keys=True, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
