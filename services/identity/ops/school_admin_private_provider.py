#!/usr/bin/env python3
"""File: services/identity/ops/school_admin_private_provider.py
Purpose: Prepare one reviewed local DEV Keycloak client and synthetic accounts,
    without changing the existing realm, public ingress or product database.
Related: keycloak_private_dev.py, config/school_admin_dev_settings.py,
    identity_bff/oidc.py, tests/test_school_admin_private_provider.py,
    ADR0003 and M01 PR320 / S03 PR389.

Plan is read-only. Apply requires exact separately approved plan SHA256.
SOURCE-ONLY HOLD: live apply is disabled pending actual Keycloak qualification.
This candidate does not certify signed OIDC subjects.
Never use it on PROD, disclose credentials, replay an uncertain attempt,
or expose the master/admin endpoints through a browser-facing proxy.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import secrets
import socket
import stat
import subprocess
import time
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import build_opener, HTTPRedirectHandler, ProxyHandler, Request
from uuid import UUID

import keycloak_private_dev as provider

# Section: Exact existing DEV deployment, new client and synthetic fixtures.
HOST = "truexdevelopment"
SERVER = "http://127.0.0.1:18080"
REALM = "omnilyzer-dev"
CLIENT = "sumlaude-school-admin-dev"
ORIGIN = "https://school-admin-dev.localhost:18444"
VOLUME = provider.PROJECT + "_keycloak_data"
OPERATOR_SHA = "fe6842430eeef86209c6a83904a18fa09a33f37fcc79e9bdef36f678e087876b"
ACCOUNTS = {role: "m01-school-admin-" + role + "-20261204"
            for role in ("author", "reviewer", "unbound")}
ADMIN_PATH = "/admin/realms/" + REALM


def refuse(code):
    """Return a stable nonsecret HOLD reason."""
    raise RuntimeError("M01_PRIVATE_PROVIDER_HOLD_" + code)


def require(condition, code):
    """Deny unexpected metadata rather than repairing it implicitly."""
    if not condition:
        refuse(code)


def digest(data):
    """Compute the SHA256 identity of reviewed source or packet bytes."""
    return hashlib.sha256(data).hexdigest()


def client_spec():
    """One exact confidential PKCE client; no browser password/token flow."""
    return {
        "clientId": CLIENT, "name": "Synthetic school administration DEV",
        "protocol": "openid-connect", "enabled": False,
        "publicClient": False, "clientAuthenticatorType": "client-secret",
        "standardFlowEnabled": True, "implicitFlowEnabled": False,
        "directAccessGrantsEnabled": False, "serviceAccountsEnabled": False,
        "fullScopeAllowed": False, "redirectUris": [ORIGIN + "/auth/callback"],
        "webOrigins": [ORIGIN], "attributes": {"pkce.code.challenge.method": "S256"},
        "defaultClientScopes": ["profile", "email"], "optionalClientScopes": [],
    }


def user_spec(role):
    """Only explicitly synthetic adults; S03 separately authorizes school access."""
    username = ACCOUNTS[role]
    return {"username": username, "firstName": "Synthetic", "lastName": role,
            "email": username + "@example.invalid", "emailVerified": True,
            "enabled": False, "requiredActions": [], "groups": []}


# Section: Read-only target and ownership checks, no secret reads.
def command(*args, timeout=20):
    """Use only fixed arguments and the existing user's local Docker context."""
    env = {"PATH": "/usr/local/bin:/usr/bin:/bin", "HOME": str(Path.home()), "LC_ALL": "C",
           "DOCKER_HOST": "unix:///var/run/docker.sock"}
    try:
        result = subprocess.run(args, env=env, capture_output=True, text=True,
                                timeout=timeout, check=False)
    except (OSError, subprocess.TimeoutExpired):
        refuse("COMMAND_UNAVAILABLE")
    require(result.returncode == 0, "COMMAND_FAILED")
    return result.stdout


def private_path(path, *, directory=False):
    """Check exact existing nonlinked, owner-only runtime custody."""
    meta = path.lstat()
    require(meta.st_uid == os.getuid() and not path.is_symlink()
            and (stat.S_ISDIR(meta.st_mode) if directory else
                 stat.S_ISREG(meta.st_mode) and meta.st_nlink == 1)
            and stat.S_IMODE(meta.st_mode) == (0o700 if directory else 0o600),
            "CUSTODY")


def startup_inputs():
    """Bind existing startup inputs and reject Compose environment overrides."""
    for name in (".env", "realm.json", "compose.yaml"):
        private_path(provider.BASE / name)
    env = (provider.BASE / ".env").read_bytes()
    entries = {}
    for line in env.decode("ascii").splitlines():
        name, sep, value = line.partition("=")
        require(sep and name not in entries and value
                and all(c.isascii() and (c.isalnum() or c in "_-") for c in value),
                "ENV_FORMAT")
        entries[name] = value
    require(set(entries) == {"KEYCLOAK_DB_PASSWORD", "KEYCLOAK_BOOTSTRAP_ADMIN_USERNAME",
                              "KEYCLOAK_BOOTSTRAP_ADMIN_PASSWORD"}, "ENV_KEY_SET")
    require(entries["KEYCLOAK_BOOTSTRAP_ADMIN_USERNAME"] == "dev-operator"
            and len(entries["KEYCLOAK_DB_PASSWORD"]) >= 32
            and len(entries["KEYCLOAK_BOOTSTRAP_ADMIN_PASSWORD"]) >= 32, "ENV_CONTRACT")
    original = (provider.BASE / "compose.yaml").read_text()
    require(original == provider.COMPOSE, "COMPOSE_DRIFT")
    realm = (provider.BASE / "realm.json").read_bytes()
    parsed = json.loads(realm)
    rows = parsed.get("clients", [])
    require(len(rows) == 1 and isinstance(rows[0].get("secret"), str)
            and len(rows[0]["secret"]) >= 32, "ORIGINAL_REALM_DRIFT")
    require(parsed == provider.realm(rows[0]["secret"]), "ORIGINAL_REALM_DRIFT")
    # Existing data volume must contain the realm. Never import one here.
    mount = "    volumes:\n      - ./realm.json:/opt/keycloak/data/import/omnilyzer-dev.json:ro\n"
    require(original.count('command: ["start", "--import-realm"]') == 1
            and original.count(mount) == 1, "COMPOSE_SOURCE_SHAPE")
    candidate = original.replace('command: ["start", "--import-realm"]', 'command: ["start"]')
    candidate = candidate.replace(mount, "")
    return env, realm, candidate.encode(), entries


def plan():
    """Bind the existing stopped DEV provider and exact proposed additions."""
    require(socket.gethostname().split(".")[0] == HOST and os.geteuid() != 0,
            "HOST_OR_UID")
    require(digest(Path(provider.__file__).read_bytes()) == OPERATOR_SHA,
            "ORIGINAL_PROVIDER_SOURCE_DRIFT")
    private_path(provider.BASE, directory=True)
    env, realm, compose, _ = startup_inputs()
    require(not command("docker", "ps", "-a", "--filter",
                        "label=com.docker.compose.project=" + provider.PROJECT,
                        "--format", "{{.ID}}").strip(), "PROJECT_ALREADY_EXISTS")
    require(not command("docker", "ps", "-a", "--filter", "volume=" + VOLUME,
                        "--format", "{{.ID}}").strip(), "VOLUME_IN_USE")
    volume = json.loads(command("docker", "volume", "inspect", VOLUME))
    require(len(volume) == 1 and volume[0]["Name"] == VOLUME
            and volume[0]["Driver"] == "local"
            and not volume[0].get("Options")
            and volume[0].get("Labels", {}).get("com.docker.compose.project") == provider.PROJECT,
            "VOLUME_DRIFT")
    for image, image_id in provider.IMAGE_IDS.items():
        require(command("docker", "image", "inspect", "--format", "{{.Id}}",
                        image).strip() == image_id, "IMAGE_DRIFT")
    own = json.loads(command("tailscale", "status", "--json")).get("Self", {})
    require(own.get("Online") is True and
            own.get("DNSName", "").rstrip(".") == provider.TAILNET_NAME, "TAILNET_DRIFT")
    no_ingress()
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", provider.PORT))
    receipt = provider.BASE / "school-admin-20261204"
    require(not receipt.exists() and not receipt.is_symlink(), "PRIOR_ATTEMPT")
    return {
        "host": HOST, "operator": digest(Path(__file__).read_bytes()),
        "provider_source": OPERATOR_SHA, "images": provider.IMAGE_IDS,
        "compose": digest(compose),
        "startup_env_digest": digest(env), "original_import_digest": digest(realm),
        "volume": {"name": VOLUME, "created": volume[0]["CreatedAt"]},
        "issuer": provider.ISSUER, "client": client_spec(),
        "accounts": [user_spec(role) for role in ACCOUNTS],
        "scope": "existing provider loopback start and new disabled synthetic client/accounts only",
        "excluded": ["existing realm/client/user changes", "TLS or tailnet ingress",
                     "product DB or school grants", "verified OIDC subject assertion", "PROD"],
    }


def no_ingress():
    """Refuse any existing Serve or Funnel configuration, never modify it."""
    routes = json.loads(command("tailscale", "serve", "status", "--json") or "{}") or {}
    require(not routes.get("Web") and not routes.get("TCP")
            and not any(routes.get("AllowFunnel", {}).values()), "INGRESS_PRESENT")


def encoded(value):
    """Canonical secret-free plan bytes for exact owner authorization."""
    return (json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n").encode()


def durable(path, value):
    """Persist private one-time custody before submission; refuse overwrite."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(value)
        stream.flush()
        os.fsync(stream.fileno())
    fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


# Section: Existing local administrator access; no product password grant.
class NoRedirect(HTTPRedirectHandler):
    """Reject redirects rather than sending a local admin token elsewhere."""
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        """Never follow a redirect."""
        return None


def local_request(path, *, token=None, data=None, form=False, method="GET", expected=200):
    """Fixed loopback HTTP only; never log body, token or original HTTP error."""
    require(path.startswith("/") and not path.startswith("//") and "://" not in path,
            "INVALID_LOCAL_PATH")
    headers = {"Accept": "application/json"}
    body = None
    if token is not None:
        headers["Authorization"] = "Bearer " + token
    if data is not None:
        body = (urlencode(data).encode() if form else encoded(data))
        headers["Content-Type"] = ("application/x-www-form-urlencoded" if form
                                   else "application/json")
    try:
        with build_opener(ProxyHandler({}), NoRedirect()).open(
                Request(SERVER + path, data=body, headers=headers, method=method), timeout=10) as response:
            require(response.status == expected, "HTTP_STATUS")
            result = response.read(1048577)
    except (HTTPError, URLError, OSError):
        refuse("LOCAL_HTTP_FAILED")
    require(len(result) <= 1048576, "HTTP_BODY_LIMIT")
    return json.loads(result) if result else None


def verify_started_provider(spec):
    """Bind actual service images, mounted database volume and network path."""
    containers = {}
    for name, image, port in (
            ("keycloak", provider.KEYCLOAK_IMAGE, {"8080/tcp": [{"HostIp": "127.0.0.1",
                                                                 "HostPort": str(provider.PORT)}]}),
            ("keycloak-db", provider.POSTGRES_IMAGE, {})):
        ids = command("docker", "ps", "--filter", "label=com.docker.compose.project=" + provider.PROJECT,
                      "--filter", "label=com.docker.compose.service=" + name,
                      "--format", "{{.ID}}").splitlines()
        require(len(ids) == 1, "STARTED_PROJECT_IDENTITY")
        data = json.loads(command("docker", "inspect", "--format", '{{json .Image}}', ids[0]))
        require(data == provider.IMAGE_IDS[image], "STARTED_IMAGE")
        bindings = json.loads(command("docker", "inspect", "--format",
            '{{json .HostConfig.PortBindings}}', ids[0])) or {}
        require(bindings == port, "STARTED_PORT_BINDING")
        mounts = json.loads(command("docker", "inspect", "--format", '{{json .Mounts}}', ids[0]))
        if name == "keycloak-db":
            require(len(mounts) == 1 and mounts[0].get("Type") == "volume"
                    and mounts[0].get("Name") == VOLUME
                    and mounts[0].get("Destination") == "/var/lib/postgresql/data"
                    and mounts[0].get("RW") is True, "STARTED_VOLUME")
        else:
            require(not mounts, "UNEXPECTED_PROVIDER_MOUNT")
        containers[name] = json.loads(command("docker", "inspect", "--format",
                                     '{{json .NetworkSettings.Networks}}', ids[0]))
    volume = json.loads(command("docker", "volume", "inspect", VOLUME))
    require(len(volume) == 1 and volume[0]["Name"] == spec["volume"]["name"]
            and volume[0]["CreatedAt"] == spec["volume"]["created"], "STARTED_VOLUME_DRIFT")
    private_name = provider.PROJECT + "_private-db"
    frontend_name = provider.PROJECT + "_frontend"
    require(set(containers["keycloak-db"]) == {private_name}
            and set(containers["keycloak"]) == {private_name, frontend_name}, "STARTED_NETWORKS")
    a, b = containers["keycloak-db"][private_name], containers["keycloak"][private_name]
    require(a.get("NetworkID") and a["NetworkID"] == b.get("NetworkID")
            and "keycloak-db" in a.get("Aliases", []), "STARTED_DB_ROUTE")
    require(command("docker", "network", "inspect", "--format", "{{.Internal}}",
                    a["NetworkID"]).strip() == "true", "STARTED_DB_NETWORK_NOT_INTERNAL")
    no_ingress()


def operator_token(entries):
    """Use existing DEV bootstrap credentials only after approved local startup."""
    metadata = local_request("/realms/master/.well-known/openid-configuration")
    require(metadata.get("issuer") == provider.ORIGIN + "/realms/master",
            "MASTER_ISSUER")
    # Existing local administrative bootstrap only. Never used for end-user
    # sign-in, and the new client explicitly disables direct access grants.
    result = local_request("/realms/master/protocol/openid-connect/token", method="POST",
        form=True, data={"grant_type": "password", "client_id": "admin-cli",
                        "username": entries["KEYCLOAK_BOOTSTRAP_ADMIN_USERNAME"],
                        "password": entries["KEYCLOAK_BOOTSTRAP_ADMIN_PASSWORD"]})
    token = result.get("access_token")
    require(isinstance(token, str) and bool(token), "ADMIN_TOKEN")
    return token


def select(token, collection, field, value, *, absent=False):
    """Select exact unique object only; no user values are printed."""
    rows = local_request(ADMIN_PATH + "/" + collection + "?" +
                         urlencode({field: value, "exact": "true"}), token=token)
    require(isinstance(rows, list), "LIST_RESPONSE")
    matches = [row for row in rows if row.get(field) == value]
    require(len(matches) == (0 if absent else 1), "OBJECT_EXISTS_OR_MISSING")
    if absent:
        return None
    row = matches[0]
    require(str(UUID(row["id"])) == row["id"], "OBJECT_ID")
    return row


def inventory(token, collection):
    """Compare existing DEV realm objects in memory, without logging user values."""
    rows = local_request(ADMIN_PATH + "/" + collection + "?first=0&max=201", token=token)
    require(isinstance(rows, list) and len(rows) <= 200, "INVENTORY_LIMIT")
    result = {}
    for row in rows:
        key = row.get("id")
        require(isinstance(key, str) and str(UUID(key)) == key and key not in result,
                "INVENTORY_ID")
        result[key] = row
    if collection == "users":
        count = local_request(ADMIN_PATH + "/users/count", token=token)
        require(type(count) is int and count == len(result), "USER_INVENTORY_INCOMPLETE")
    return result


def verify_client(row, token):
    """Prove security-sensitive properties and actual assigned client scopes."""
    wanted = client_spec()
    for key, value in wanted.items():
        if key in ("defaultClientScopes", "optionalClientScopes"):
            continue
        if key == "attributes":
            require(row.get(key, {}).get("pkce.code.challenge.method") == "S256", "CLIENT_PKCE")
        else:
            require(row.get(key) == value, "CLIENT_CONTRACT")
    base = ADMIN_PATH + "/clients/" + row["id"]
    for suffix, key in (("/default-client-scopes", "defaultClientScopes"),
                        ("/optional-client-scopes", "optionalClientScopes")):
        actual = local_request(base + suffix, token=token)
        require(isinstance(actual, list) and sorted(r["name"] for r in actual) == sorted(wanted[key]),
                "CLIENT_SCOPE")


def verify_realm(token):
    """Check synthetic-only policy and no newly inherited management roles."""
    realm = local_request(ADMIN_PATH, token=token)
    require(realm.get("realm") == REALM and realm.get("enabled") is True
            and realm.get("registrationAllowed") is False
            and realm.get("resetPasswordAllowed") is False
            and realm.get("loginWithEmailAllowed") is False, "REALM_POLICY")
    require(local_request(ADMIN_PATH + "/identity-provider/instances", token=token) == []
            and local_request(ADMIN_PATH + "/default-groups", token=token) == [],
            "REALM_EXTERNAL_PROVIDER_OR_DEFAULT_GROUPS")
    return select(token, "clients", "clientId", "realm-management")["id"]


def verify_user(row, token, role, clients):
    """Deny all inherited application authority except standard account self-service."""
    expected = user_spec(role)
    for key in ("username", "email", "emailVerified", "enabled"):
        require(row.get(key) == expected[key], "USER_CONTRACT")
    user = ADMIN_PATH + "/users/" + row["id"]
    require(local_request(user + "/groups", token=token) == [], "USER_GROUP")
    roles = local_request(user + "/role-mappings/realm/composite", token=token)
    require(isinstance(roles, list) and all(
        r.get("name") in {"default-roles-" + REALM, "offline_access", "uma_authorization"}
        for r in roles), "UNEXPECTED_REALM_ROLE")
    for client_id, client in clients.items():
        actual = local_request(user + "/role-mappings/clients/" + client_id + "/composite", token=token)
        allowed = ({"manage-account", "manage-account-links", "view-profile"}
                   if client.get("clientId") == "account" else set())
        require(isinstance(actual, list) and all(r.get("name") in allowed for r in actual),
                "UNEXPECTED_CLIENT_ROLE")
    credentials = local_request(user + "/credentials", token=token)
    require(isinstance(credentials, list) and len(credentials) == 1
            and credentials[0].get("type") == "password", "PASSWORD_METADATA")
    require(row.get("requiredActions", []) == [], "USER_ACTIONS")


def provision_objects(token, credentials):
    """Create only the new disabled objects and compare preexisting objects."""
    verify_realm(token)
    previous_clients = inventory(token, "clients")
    previous_users = inventory(token, "users")
    select(token, "clients", "clientId", "sumlaude-bff-dev")
    select(token, "clients", "clientId", CLIENT, absent=True)
    for name in ACCOUNTS.values():
        select(token, "users", "username", name, absent=True)
    local_request(ADMIN_PATH + "/clients", token=token, method="POST", expected=201,
                  data={**client_spec(), "secret": credentials["client_secret"]})
    client = select(token, "clients", "clientId", CLIENT)
    verify_client(client, token)
    secret = local_request(ADMIN_PATH + "/clients/" + client["id"] + "/client-secret", token=token)
    require(secret.get("value") == credentials["client_secret"], "CLIENT_SECRET_MISMATCH")
    current_clients = inventory(token, "clients")
    require(set(current_clients) == set(previous_clients) | {client["id"]}, "CLIENT_INVENTORY_DRIFT")
    new_users = set()
    for role in ACCOUNTS:
        local_request(ADMIN_PATH + "/users", token=token, method="POST", expected=201,
                      data={**user_spec(role), "credentials": [{
                          "type": "password", "value": credentials["passwords"][role],
                          "temporary": False}]})
        row = select(token, "users", "username", ACCOUNTS[role])
        verify_user(row, token, role, current_clients)
        new_users.add(row["id"])
    final_clients = inventory(token, "clients")
    final_users = inventory(token, "users")
    require(set(final_clients) == set(previous_clients) | {client["id"]}
            and all(final_clients[k] == v for k, v in previous_clients.items()),
            "EXISTING_CLIENT_DRIFT")
    require(len(new_users) == len(ACCOUNTS)
            and set(final_users) == set(previous_users) | new_users
            and all(final_users[k] == v for k, v in previous_users.items()),
            "EXISTING_USER_DRIFT")


# Section: Exact one-time approved provider operation. No product DB writes.
def apply(owner_go):
    """Start existing provider and create only the agreed new local objects."""
    spec = plan()
    packet = encoded(spec)
    require(owner_go == digest(packet), "EXACT_OWNER_GO_REQUIRED")
    refuse("LIVE_QUALIFICATION_REQUIRED")
    os.umask(0o077)
    receipt = provider.BASE / "school-admin-20261204"
    receipt.mkdir(mode=0o700)
    fd = os.open(receipt.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)
    durable(receipt / "attempt.json", packet)
    credentials = {"client_secret": secrets.token_urlsafe(48),
                   "passwords": {role: secrets.token_urlsafe(48) for role in ACCOUNTS}}
    durable(receipt / "synthetic-credentials.json", encoded(credentials))
    # Snapshot the exact approved inputs. The old import is not mounted.
    env, realm, compose, entries = startup_inputs()
    require(digest(env) == spec["startup_env_digest"]
            and digest(realm) == spec["original_import_digest"]
            and digest(compose) == spec["compose"], "APPROVED_INPUT_DRIFT")
    durable(receipt / "provider.env", env)
    durable(receipt / "compose.yaml", compose)
    command("docker", "compose", "--project-name", provider.PROJECT,
            "--project-directory", str(receipt), "--env-file", str(receipt / "provider.env"),
            "--file", str(receipt / "compose.yaml"), "up", "--detach",
            "--no-build", "--pull", "never", timeout=150)
    verify_started_provider(spec)
    deadline = time.monotonic() + 90
    while True:
        try:
            discovery = local_request("/realms/" + REALM + "/.well-known/openid-configuration")
            break
        except RuntimeError:
            if time.monotonic() >= deadline:
                refuse("EXISTING_REALM_NOT_READY")
            time.sleep(2)
    require(discovery.get("issuer") == provider.ISSUER, "DEV_ISSUER")
    token = operator_token(entries)
    provision_objects(token, credentials)
    no_ingress()
    durable(receipt / "prepared", (owner_go + "\n").encode())
    print("M01_LOCAL_DEV_CLIENT_AND_DISABLED_SYNTHETIC_ACCOUNTS_PREPARED")


def main():
    """Expose read-only plan and exact approved one-time apply only."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("plan", "apply"))
    parser.add_argument("--owner-go-sha")
    args = parser.parse_args()
    try:
        if args.action == "plan":
            packet = encoded(plan())
            print(packet.decode(), end="")
            print("M01_PRIVATE_PROVIDER_PACKET_SHA256=" + digest(packet))
        else:
            apply(args.owner_go_sha)
    except (RuntimeError, OSError, ValueError, TypeError, KeyError, AttributeError) as exc:
        # Preserve our own fixed reason, not exception/HTTP/credential text.
        reason = str(exc)
        if reason.startswith("M01_PRIVATE_PROVIDER_HOLD_") and reason.replace("_", "").isalnum():
            print(reason)
        # Preserve stable safe diagnostics, not exception/HTTP/credential text.
        # An attempted operation remains consumed even if acknowledgement fails.
        print("M01_PRIVATE_PROVIDER_HOLD_INSPECT_PRIVATE_RECEIPT_NO_REPLAY")
        raise SystemExit(2)


if __name__ == "__main__":
    main()
