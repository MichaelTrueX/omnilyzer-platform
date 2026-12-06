"""File: services/identity/ops/school_admin_dev_enable_synthetics.py
Purpose: Enable the four existing disabled DEV pilot objects and prove signed login.
Related: school_admin_dev_signed_login.py, school_admin_private_provider.py,
    and the protected S03 Phase B handover in the M01 operations guide.

Only the approved local pilot is changed. On failure after a write, disable
the client and the three users and leave an operator-only attempt record.
"""

import hashlib
import json
import os
from pathlib import Path
import secrets
import socket
import stat
import sys
from types import ModuleType
from urllib.parse import urlencode
from uuid import UUID

# Section: Reviewed source and stable local scope.
OPS = Path(__file__).resolve().parent
PINS = {
    "school_admin_dev_signed_login.py": "314b30391a90fc7f6f5e086015a668887e9bae2974a36f7855c6a0e1228a1810",
    "school_admin_private_provider.py": "b465bdd3470cb982da98a9dff3761f4b923512991206561358661cd6c67584ce",
    "keycloak_private_dev.py": "fe6842430eeef86209c6a83904a18fa09a33f37fcc79e9bdef36f678e087876b",
}
IMPORT_SHA = "7340053f98cf7b228372ae4ccd9573aa988adfc71315144b54fde1ee3ea7f1f7"
BASE = Path("/home/trusthansen/.local/share/omnilyzer-keycloak-private-dev")
ATTEMPT = BASE.parent / "m01-pilot-signed-6e063ed"
PILOT = "omnilyzer-school-admin-dev"
ADMIN = "/admin/realms/" + PILOT


class Hold(RuntimeError):
    """A fixed, safe message with no raw admin or user data."""


def need(condition, reason):
    """Stop if any explicit approved condition differs."""
    if not condition:
        raise Hold(reason)


def sources():
    """Import only the scope-reviewed helper modules as the local nonroot operator."""
    for name in ("keycloak_private_dev", "school_admin_private_provider", "school_admin_dev_signed_login"):
        path = OPS / (name + ".py")
        data = path.read_bytes()
        need(hashlib.sha256(data).hexdigest() == PINS[path.name], "Reviewed dependency checksum mismatch")
        module = ModuleType(name)
        module.__file__ = str(path)
        sys.modules[name] = module
        exec(compile(data, str(path), "exec"), vars(module))
    return sys.modules["school_admin_private_provider"], sys.modules["school_admin_dev_signed_login"]


def local_admin_input():
    """Read the existing owner-only DEV admin input directly, without displaying it."""
    claim = BASE.lstat()
    need(stat.S_ISDIR(claim.st_mode) and claim.st_uid == 1000
         and stat.S_IMODE(claim.st_mode) == 0o700, "Unexpected provider directory custody")
    descriptor = os.open(BASE / ".env", os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    with os.fdopen(descriptor, "rb") as stream:
        meta = os.fstat(stream.fileno())
        need(stat.S_ISREG(meta.st_mode) and meta.st_uid == 1000 and meta.st_nlink == 1
             and stat.S_IMODE(meta.st_mode) == 0o600, "Unexpected provider input custody")
        data = stream.read(16385)
    need(len(data) <= 16384, "Provider input exceeds limit")
    fields = {}
    for line in data.decode("ascii").splitlines():
        name, sep, value = line.partition("=")
        need(sep and value and name not in fields, "Unexpected provider input format")
        fields[name] = value
    need(set(fields) == {"KEYCLOAK_DB_PASSWORD", "KEYCLOAK_BOOTSTRAP_ADMIN_USERNAME",
                        "KEYCLOAK_BOOTSTRAP_ADMIN_PASSWORD"}
         and fields["KEYCLOAK_BOOTSTRAP_ADMIN_USERNAME"] == "dev-operator",
         "Existing DEV administrator identity differs")
    return {name: value for name, value in fields.items() if name != "KEYCLOAK_DB_PASSWORD"}


def uuid_string(value):
    """Reject any provider object ID that could change the API resource path."""
    return isinstance(value, str) and str(UUID(value)) == value


def query_one(api, collection, field, value):
    """Resolve one unique existing imported object within the pilot realm."""
    items = api("/" + collection + "?" + urlencode({field:value, "exact":"true"}))
    need(isinstance(items, list), "Unexpected pilot inventory response")
    matches = [item for item in items if item.get(field) == value]
    need(len(matches) == 1 and uuid_string(matches[0].get("id")), "Expected pilot object differs")
    return matches[0]


def client_policy(api, local, client, enabled):
    """Verify exact callback, flow, confidential client type, and scope assignments."""
    want = local.client_spec()
    want["enabled"] = enabled
    attrs = client.get("attributes", {})
    need(client.get("authorizationServicesEnabled") in (None, False)
         and not client.get("adminUrl")
         and not attrs.get("backchannel.logout.url")
         and not attrs.get("frontchannel.logout.url"), "Unexpected pilot administration or logout settings")
    for key, value in want.items():
        if key == "attributes":
            need(client.get("attributes", {}).get("pkce.code.challenge.method") == "S256",
                 "Pilot client PKCE differs")
        elif key not in ("defaultClientScopes", "optionalClientScopes"):
            need(client.get(key) == value, "Pilot client metadata differs: " + key)
    for path, key in (("default-client-scopes", "defaultClientScopes"),
                      ("optional-client-scopes", "optionalClientScopes")):
        items = api("/clients/" + client["id"] + "/" + path)
        need(isinstance(items, list) and sorted(item["name"] for item in items) == sorted(want[key]),
             "Pilot client scopes differ")


def user_policy(api, local, user, role, enabled, client_inventory):
    """Prove scope, disabled/enabled state, and lack of school or management authority."""
    want = local.user_spec(role)
    want["enabled"] = enabled
    for key in ("username", "email", "emailVerified", "enabled", "requiredActions"):
        need(user.get(key) == want[key], "Synthetic user metadata differs: " + key)
    resource = "/users/" + user["id"]
    need(api(resource + "/groups") == [], "Unexpected synthetic user group")
    allowed = {"default-roles-" + PILOT, "offline_access", "uma_authorization"}
    roles = api(resource + "/role-mappings/realm/composite")
    need(isinstance(roles, list) and all(row.get("name") in allowed for row in roles),
         "Unexpected synthetic realm role")
    mappings = api(resource + "/role-mappings")
    need(set(mappings.get("clientMappings", {})) <= {"account"}, "Unexpected direct pilot user role")
    for item in client_inventory:
        allowed = ({"manage-account", "manage-account-links", "view-profile"}
                   if item["clientId"] == "account" else set())
        roles = api(resource + "/role-mappings/clients/" + item["id"] + "/composite")
        need(isinstance(roles, list) and all(row.get("name") in allowed for row in roles),
             "Unexpected effective synthetic client role")


def existing_objects(api, local, signed):
    """Require the exact disabled client and only the approved three imported users."""
    realm = api("")
    need(realm.get("realm") == PILOT and realm.get("enabled") is True
         and realm.get("sslRequired") == "all"
         and all(realm.get(flag) is False for flag in (
             "registrationAllowed", "resetPasswordAllowed", "loginWithEmailAllowed")),
         "Pilot realm policy differs")
    need(api("/identity-provider/instances") == [] and api("/default-groups") == [],
         "Unexpected external identity provider or default group")
    need(api("/events/config").get("adminEventsDetailsEnabled") is False,
         "Admin-event details must be disabled for credential operations")
    need(api("/users/count") == len(signed.ACCOUNTS), "Extra users present in the pilot")
    inventory = api("/clients?first=0&max=201")
    need(isinstance(inventory, list) and 3 <= len(inventory) <= 200
         and all(uuid_string(item.get("id")) and isinstance(item.get("clientId"), str) for item in inventory)
         and len({item["id"] for item in inventory}) == len(inventory)
         and len({item["clientId"] for item in inventory}) == len(inventory),
         "Pilot client inventory is incomplete or invalid")
    client = query_one(api, "clients", "clientId", signed.CLIENT)
    client_policy(api, local, client, False)
    need({(item["id"],item["clientId"]) for item in inventory} >= {(client["id"], signed.CLIENT)}
         and {"realm-management", "account"} <= {item["clientId"] for item in inventory},
         "Expected default and pilot clients are missing")
    users = {}
    for role, username in signed.ACCOUNTS.items():
        row = query_one(api, "users", "username", username)
        user_policy(api, local, row, role, False, inventory)
        need(api("/users/" + row["id"] + "/credentials") == [],
             "Imported user already has credentials; reconcile before starting")
        users[role] = row
    need(len({row["id"] for row in users.values()}) == len(users), "Pilot user IDs are not distinct")
    return client, users, inventory


def disable(api, resources):
    """Disable only the approved resources and prove the resulting state."""
    errors = 0
    for rid in resources:
        try:
            api(rid, method="PUT", data={"enabled": False}, expected=204)
            need(api(rid).get("enabled") is False, "Rollback proof failed")
        except Exception:
            errors += 1
        if rid.startswith("/users/"):
            try:
                api(rid + "/logout", method="POST", expected=204)
                need(api(rid + "/sessions") == [], "Rollback session proof failed")
            except Exception:
                errors += 1
    need(not errors, "Pilot rollback incomplete; verify disabled objects and sessions locally")


def verify_provider(local, signed):
    """Bind loopback credentials to the exact existing provider and its known signing keys."""
    project = "omnilyzer-keycloak-private-dev"
    image_ids = local.provider.IMAGE_IDS
    for service, image, ports in (
        ("keycloak", local.provider.KEYCLOAK_IMAGE,
         {"8080/tcp": [{"HostIp": "127.0.0.1", "HostPort": "18080"}]}),
        ("keycloak-db", local.provider.POSTGRES_IMAGE, {}),
    ):
        ids = local.command("docker", "ps", "-q", "--filter", "label=com.docker.compose.project=" + project,
                            "--filter", "label=com.docker.compose.service=" + service).splitlines()
        need(len(ids) == 1, "Expected running provider service is missing")
        fmt = "{{json .Image}}|{{json .HostConfig.PortBindings}}|{{json .Mounts}}|{{json .HostConfig.RestartPolicy.Name}}"
        result = local.command("docker", "inspect", "--format", fmt, ids[0]).strip()
        ident, bindings, mounts, restart = (json.loads(field) for field in result.split("|"))
        need(ident == image_ids[image] and (bindings or {}) == ports and restart in ("", "no")
             and len(mounts) == 1, "Existing provider runtime differs from its qualified shape")
        mount = mounts[0]
        if service == "keycloak":
            name = "omnilyzer-school-admin-dev-realm.json"
            need(mount.get("Type") == "bind" and mount.get("Source") == str(BASE / name)
                and mount.get("Destination") == "/opt/keycloak/data/import/" + name
                and mount.get("RW") is False, "Provider import mount changed")
        else:
            need(mount.get("Type") == "volume" and mount.get("Name") == project + "_keycloak_data"
                and mount.get("Destination") == "/var/lib/postgresql/data", "Provider volume changed")
    digest = local.command("docker", "volume", "inspect", "--format", "{{.CreatedAt}}",
                           project + "_keycloak_data").strip()
    need(digest == "2026-11-02T08:21:03Z", "Provider volume creation identity changed")
    route = "/realms/" + PILOT
    metadata = local.local_request(route + "/.well-known/openid-configuration")
    need(metadata.get("issuer") == signed.ISSUER, "Loopback pilot issuer changed")
    jwks = local.local_request(route + "/protocol/openid-connect/certs")
    ordered = sorted(jwks["keys"], key=lambda key: key["kid"])
    digest = hashlib.sha256(json.dumps(ordered, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    need(digest == signed.JWKS_SHA, "Loopback pilot keys changed")


def activate(local, signed, admin):
    """Apply the one approved change and produce a protected signed receipt."""
    def connect():
        """Use the existing loopback DEV management endpoint and a short-lived session."""
        verify_provider(local, signed)
        token = local.operator_token(admin)

        def api(path, **options):
            """Confine all management requests to the exact pilot realm."""
            return local.local_request(ADMIN + path, token=token, **options)
        return api

    api = connect()
    client, users, inventory = existing_objects(api, local, signed)
    cid = "/clients/" + client["id"]
    resources = {role: "/users/" + user["id"] for role, user in users.items()}
    ATTEMPT.mkdir(mode=0o700)
    signed.write_receipt(ATTEMPT / "attempt.json", {"issuer": signed.ISSUER, "client": signed.CLIENT,
                         "object_count": 4, "source_commit": "6e063ed4c72f0d48f457e690ec088c3d3f374ef1"})
    print("M01_PILOT_EXACT_FOUR_DISABLED_OBJECTS_VERIFIED", flush=True)
    try:
        generated = api(cid + "/client-secret", method="POST", data={}, expected=200).get("value")
        need(isinstance(generated, str) and 24 <= len(generated) <= 256,
             "Confidential pilot secret generation failed")
        accounts = {}
        for role, user in users.items():
            password = secrets.token_urlsafe(48)
            api(resources[role] + "/reset-password", method="PUT", expected=204,
                data={"type":"password", "value":password, "temporary":False})
            accounts[role] = {"subject": user["id"], "password": password}
        signed.write_receipt(ATTEMPT / "credentials.json", {"client_secret":generated, "accounts":accounts})
        oidc = signed.product_client(generated)
        for role, rid in resources.items():
            api(rid, method="PUT", data={"enabled":True}, expected=204)
            user_policy(api, local, api(rid), role, True, inventory)
        api(cid, method="PUT", data={"enabled":True}, expected=204)
        client_policy(api, local, api(cid), True)
        print("M01_PILOT_ACTIVATED_VERIFYING_SIGNED_LOGIN", flush=True)
        principals = [signed.login(oidc, role, accounts[role]) for role in signed.ACCOUNTS]
        result = signed.write_receipt(ATTEMPT / "signed-subjects.json", {
            "client":signed.CLIENT, "jwks_sha256":signed.JWKS_SHA,
            "scope":"synthetic signed DEV identity only",
            "product_verifier_sha256":signed.PRODUCT_VERIFIER_SHA, "principals":principals})
    except BaseException:
        try:
            try:
                disable(api, (cid, *resources.values()))
            except Hold:
                disable(connect(), (cid, *resources.values()))
            signed.write_receipt(ATTEMPT / "disabled-after-hold.json", {"disabled_count":4})
            print("M01_PILOT_FOUR_OBJECTS_DISABLED_AFTER_HOLD", file=sys.stderr, flush=True)
        except Exception:
            print("M01_PILOT_ROLLBACK_UNVERIFIED", file=sys.stderr, flush=True)
        raise
    print("M01_SIGNED_DEV_PILOT_PASS identities=3", flush=True)
    print("protected_receipt_sha256=" + result, flush=True)


def main():
    """Require the already-approved local host, operator and imported source."""
    try:
        need(sys.argv[1:] == ["activate"] and sys.flags.isolated and sys.flags.dont_write_bytecode
             and socket.gethostname().split(".")[0] == "truexdevelopment"
             and os.getuid() == os.geteuid() == 1000, "Requires the isolated local DUT operator")
        need(not any(os.environ.get(key) for key in os.environ
                     if key.lower().endswith("_proxy") or key in (
                         "SSL_CERT_FILE", "SSL_CERT_DIR", "SSLKEYLOGFILE", "DJANGO_SETTINGS_MODULE")),
             "Use a clean TLS environment")
        need(not os.path.lexists(ATTEMPT), "Existing activation attempt requires review")
        need(hashlib.sha256((BASE/"omnilyzer-school-admin-dev-realm.json").read_bytes()).hexdigest()
             == IMPORT_SHA, "Imported pilot fixture checksum differs")
        os.umask(0o077)
        local, signed = sources()
        activate(local, signed, local_admin_input())
    except Hold as error:
        print("M01_PILOT_ACTIVATION_HOLD: " + str(error), file=sys.stderr)
        return 1
    except Exception as error:
        # Imported helpers emit stable codes. Other exceptions may carry HTTP
        # contents, callback arguments or secret values, so omit their text.
        reason = str(error)
        if not (reason.startswith("M01_PRIVATE_PROVIDER_HOLD_") and reason.replace("_", "").isalnum()):
            reason = type(error).__name__
        print("M01_PILOT_ACTIVATION_HOLD: " + reason, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
