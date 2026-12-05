"""File: services/identity/ops/render_school_admin_dev_realm.py
Purpose: Render a disabled private DEV school administrator startup realm for review.
Related: ops/school_admin_private_provider.py, config/settings.py,
    tests/test_school_admin_dev.py and docs/operations/m01-school-admin-integration-20261204.md.
The renderer writes credential-free JSON to standard output.
"""
import argparse
import json

from school_admin_private_provider import ACCOUNTS, client_spec, user_spec

# Section: Separate issuer on the existing private DEV Keycloak server.
REALM = "omnilyzer-school-admin-dev"


def realm_spec():
    """Render the reviewed client and disabled synthetic users under a separate issuer."""
    return {
        "realm": REALM,
        "enabled": True,
        "sslRequired": "all",
        "registrationAllowed": False,
        "resetPasswordAllowed": False,
        "loginWithEmailAllowed": False,
        "clients": [client_spec()],
        "users": [user_spec(role) for role in ACCOUNTS],
    }


def main():
    """Print the reviewed startup-import shape using the no-argument CLI."""
    argparse.ArgumentParser(description=__doc__).parse_args()
    print(json.dumps(realm_spec(), indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
