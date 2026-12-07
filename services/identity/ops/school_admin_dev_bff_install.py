"""File: services/identity/ops/school_admin_dev_bff_install.py
Purpose: Activate the reviewed private BFF and its loopback-only HTTPS test origin.
Related: the staged BFF archive, school_admin_dev_settings.py and the M01/S03 receipts.

The owner confirms locally after the read-only preflight. Existing credentials
are consumed locally; neither credentials nor response bodies are logged.
"""

import base64
import fcntl
import grp
import hashlib
import io
import json
import os
from pathlib import Path
import re
import secrets
import select
import socket
import stat
import subprocess
import sys
import tarfile
import time


# Section: Pinned package and local custody. No alternate host or deployment paths.
HOST = "truexdevelopment"
QA_HOST = "school-admin-dev.localhost"
QA_PORT = 18444
RELEASE = "830f0d5abbf253b604fe404d086ba9ef2fad3c45"
BASE = Path("/opt/sumlaude-school-admin-dev")
ROOT = BASE / "releases" / RELEASE
CONF = Path("/etc/sumlaude-school-admin-dev")
STATE = Path("/var/lib/sumlaude-school-admin-dev")
ATTEMPT = STATE / "m01-bff-830f0d5"
FAILED_BASE = BASE.with_name("sumlaude-school-admin-dev.failed-4392e7c")
PHASE_B = STATE / "phase-b-f89b967" / "verified.json"
PHASE_B_SHA = "0b80c56e7ec12283c535eea662e6662bad29d99d7de9248d0666458b582d3bb0"
KEYCLOAK = Path("/home/trusthansen/.local/share/m01-pilot-signed-6e063ed")
ARCHIVE = Path("/home/trusthansen/.local/share/m01-bff-inactive-830f0d5-9vugzc8x/school-admin-dev-bff.tar.gz")
ARCHIVE_SHA = "fe299f9c6a4b0b120e4deb0d5b50b0ecd3ae8ea151e7ef05ac53a6ed23cf14f9"
UNIT = "sumlaude-school-admin-dev.service"
UNIT_PATH = Path("/etc/systemd/system") / UNIT
SOCKET_UNIT = "sumlaude-school-admin-dev.socket"
SOCKET_UNIT_PATH = UNIT_PATH.with_name(SOCKET_UNIT)
SOCKET_PATH = Path("/run/m01-school-admin-bff.sock")
NGINX_PATH = Path("/etc/nginx/sites-enabled/zz-m01-school-admin-bff.conf")
CA_PATH = BASE / "qa-ca.crt"
ACTOR = "sumlaude-school-admin-dev"
ENV = {"PATH": "/usr/sbin:/usr/bin:/bin", "HOME": "/nonexistent", "LC_ALL": "C",
       "PIP_CONFIG_FILE": "/dev/null", "PIP_DISABLE_PIP_VERSION_CHECK": "1"}
SYSTEMCTL = "/usr/bin/systemctl"
NGINX = "/usr/sbin/nginx"
OPENSSL = "/usr/bin/openssl"
ORIGIN = f"https://{QA_HOST}:{QA_PORT}"


# Section: Fixed loopback test origin; expose only existing BFF routes.
SOCKET_CONFIG = b"""
[Unit]
Description=Root-owned socket for the private DEV school administration BFF
PartOf=sumlaude-school-admin-dev.service
StopWhenUnneeded=yes

[Socket]
ListenStream=/run/m01-school-admin-bff.sock
SocketUser=root
SocketGroup=www-data
SocketMode=0660
RemoveOnStop=yes
Service=sumlaude-school-admin-dev.service
"""

PROXY = r"""
upstream m01_private_bff { server unix:/run/m01-school-admin-bff.sock; }
server {
    listen 127.0.0.1:18444 ssl;
    server_name school-admin-dev.localhost;
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_certificate /etc/sumlaude-school-admin-dev/qa-origin.crt;
    ssl_certificate_key /etc/sumlaude-school-admin-dev/qa-origin.key;
    access_log off;
    error_log /var/log/nginx/m01-school-admin-bff-error.log crit;
    if ($host != "school-admin-dev.localhost") { return 404; }
    if ($ssl_server_name != "school-admin-dev.localhost") { return 404; }
    location = /school-admin/ {
        default_type text/plain;
        return 200 "Private DEV API test";
    }
    location ~ ^(/auth/(login|callback|session|csrf|logout|school-admin)|/api/valoria/school-admin/organizations/[0-9a-f-]+/programs/[0-9a-f-]+/curriculum)$ {
        proxy_pass http://m01_private_bff$uri$is_args$args;
        proxy_http_version 1.1;
        proxy_pass_request_headers off;
        proxy_set_header Host school-admin-dev.localhost:18444;
        proxy_set_header X-Forwarded-Proto https;
        proxy_set_header Content-Type $http_content_type;
        proxy_set_header Accept $http_accept;
        proxy_set_header Cookie $http_cookie;
        proxy_set_header Origin $http_origin;
        proxy_set_header Referer $http_referer;
        proxy_set_header X-CSRFToken $http_x_csrftoken;
        proxy_redirect off;
    }
    location / { return 404; }
}
"""


class Hold(RuntimeError):
    """A fixed operator message free of protected values."""


def require(condition, reason):
    """Stop on an unexpected condition."""
    if not condition:
        raise Hold(reason)


def sha(data):
    """Hash only bytes already in custody."""
    return hashlib.sha256(data).hexdigest()


def cmd(*args, timeout=25):
    """Execute a fixed local command with sanitized output."""
    proc = subprocess.run(args, env=ENV, cwd="/", text=True, capture_output=True, timeout=timeout)
    require(proc.returncode == 0, f"{Path(args[0]).name} step failed")
    return proc.stdout.strip()


def read(path, uid, mode, maximum, expected=None, *, allow_empty=False):
    """Read exact regular-file contents without following symlinks."""
    minimum = 0 if allow_empty else 1
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        require(stat.S_ISREG(info.st_mode) and info.st_uid == uid and info.st_nlink == 1
                and stat.S_IMODE(info.st_mode) == mode and minimum <= info.st_size <= maximum,
                "Input file custody differs")
        data = stream.read(maximum + 1)
    require(minimum <= len(data) <= maximum and (expected is None or sha(data) == expected),
            "Input file checksum differs")
    return data


def publish(path, data, mode=0o600):
    """Create one new protected file and refuse replacement."""
    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, mode)
    try:
        with os.fdopen(fd, "wb") as stream:
            os.fchmod(stream.fileno(), mode)
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
    except BaseException:
        path.unlink(missing_ok=True)
        raise


def env_fields(path, expected):
    """Accept only the installed, exact systemd environment names."""
    raw = read(path, 0, 0o600, 8192)
    fields = {}
    for line in raw.decode("ascii").splitlines():
        key, sep, value = line.partition("=")
        require(sep and key not in fields and value, "Unexpected environment-file format")
        fields[key] = value
    require(set(fields) == set(expected), "Unexpected environment-file key set")
    return fields


def active_admissions():
    """Confirm the live scoped links and remaining time without reading any subjects."""
    sql = """BEGIN READ ONLY;
SELECT count(*) FROM sumlaude_private.school_admin_identity_links
WHERE (id,actor) IN (('63000000-0000-4000-8000-000000000001',93001),
                     ('63000000-0000-4000-8000-000000000002',93002))
  AND adult_status='declared_adult' AND revoked_at IS NULL
  AND expires_at>clock_timestamp()+interval '15 minutes';
ROLLBACK;
"""
    args = ["/usr/bin/docker", "--host=unix:///var/run/docker.sock", "exec", "-i", "-u", "postgres",
            "067d6e174ee92d21c90bc9f42057002c8505cddd278d7a9a552ba6ea2eba051d",
            "psql", "-X", "-w", "-qAt", "-v", "ON_ERROR_STOP=1", "-U", "postgres", "-d", "sumlaude_learning"]
    proc = subprocess.run(args, input=sql, env=ENV, cwd="/", text=True, capture_output=True, timeout=12)
    require(proc.returncode == 0 and proc.stdout.strip() == "2",
            "The two Phase B admissions must still have at least 15 minutes")


def verify_failed_build(archive):
    """Recognize only the original inert build that stopped before credentials."""
    expected_dirs = ((BASE, 0o755), (BASE / "releases", 0o755), (ROOT, 0o755),
                     (ROOT / ".venv", 0o700), (ATTEMPT, 0o700))
    for directory, mode in expected_dirs:
        info = directory.lstat()
        require(stat.S_ISDIR(info.st_mode) and info.st_uid == info.st_gid == 0
                and stat.S_IMODE(info.st_mode) == mode, "Prior build directory custody differs")
    require({path.name for path in BASE.iterdir()} == {"releases"}
            and {path.name for path in (BASE / "releases").iterdir()} == {RELEASE}
            and {path.name for path in ROOT.iterdir()}
            == {"services", "wheels", ".venv", "manifest.json", "wheel-sha256.txt"}
            and {path.name for path in ATTEMPT.iterdir()} == {"attempt"},
            "Prior build layout or attempt record differs")
    require(read(ATTEMPT / "attempt", 0, 0o600, 128) == (ARCHIVE_SHA + "\n").encode(),
            "Prior attempt belongs to a different archive")
    with tarfile.open(fileobj=io.BytesIO(archive), mode="r:gz") as package:
        contents = {ROOT: {".venv"}}
        members = package.getmembers()
        require(len(members) == 32 and all(member.isfile() for member in members),
                "Unexpected prior package layout")
        for member in members:
            relative = Path(member.name)
            require(not relative.is_absolute() and relative.parts and ".." not in relative.parts,
                    "Unexpected prior archive path")
            path = ROOT / relative
            while path != ROOT:
                contents.setdefault(path.parent, set()).add(path.name)
                path = path.parent
        for directory in sorted(contents, key=lambda path: len(path.parts)):
            info = directory.lstat()
            require(stat.S_ISDIR(info.st_mode) and info.st_uid == info.st_gid == 0
                    and stat.S_IMODE(info.st_mode) == 0o755
                    and {path.name for path in directory.iterdir()} == contents[directory],
                    "Prior extracted package layout or custody differs")
        for member in members:
            with package.extractfile(member) as expected:
                read(ROOT / member.name, 0, 0o644, member.size, sha(expected.read()),
                     allow_empty=True)


def preflight():
    """Verify completed prior work, current live access and absence of target paths."""
    for directory in (CONF, STATE):
        info = directory.lstat()
        require(stat.S_ISDIR(info.st_mode) and info.st_uid == 0 and stat.S_IMODE(info.st_mode) == 0o700,
                "Root directory custody differs")
    read(PHASE_B, 0, 0o600, 8192, PHASE_B_SHA)
    for path in (FAILED_BASE, UNIT_PATH, SOCKET_UNIT_PATH, SOCKET_PATH, NGINX_PATH,
                 CONF / "identity.env", CONF / "oidc.env",
                 CONF / "owner-approved-go", CONF / "qa-origin.crt", CONF / "qa-origin.key"):
        require(not os.path.lexists(path), "Existing activation path requires review")
    require(cmd("/usr/bin/id", "-u", ACTOR) == cmd("/usr/bin/id", "-g", ACTOR) == "60017",
            "Service account identity differs")
    require(cmd("/usr/bin/id", "-G", ACTOR) == "60017", "Service account has extra groups")
    require(all(cmd(SYSTEMCTL, "show", name, "-p", "LoadState", "--value") == "not-found"
                for name in (UNIT, SOCKET_UNIT)), "Existing BFF systemd unit requires review")
    runtime = SOCKET_PATH.parent.lstat()
    require(stat.S_ISDIR(runtime.st_mode) and runtime.st_uid == 0 and not runtime.st_mode & 0o022,
            "Unexpected runtime directory custody")
    cmd(SYSTEMCTL, "is-active", "nginx.service")
    cmd(NGINX, "-t", "-q")
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", QA_PORT))
    active_admissions()
    archive = read(ARCHIVE, 1000, 0o400, 24 * 1024 * 1024, ARCHIVE_SHA)
    retry = os.path.lexists(BASE) or os.path.lexists(ATTEMPT)
    if retry:
        parent = BASE.parent.lstat()
        require(stat.S_ISDIR(parent.st_mode) and parent.st_uid == 0 and not parent.st_mode & 0o022,
                "Release parent directory custody differs")
        verify_failed_build(archive)
        print("M01_PRIVATE_BFF_PRIOR_BUILD_FAILURE_VERIFIED", flush=True)
    print("M01_PRIVATE_BFF_PREFLIGHT_PASS", flush=True)
    return archive, retry


def confirm(retry):
    """Require the local owner to confirm the exact private activation."""
    with (open("/dev/tty", "w", encoding="utf-8", buffering=1) as output,
          open("/dev/tty", "r", encoding="utf-8") as answer):
        if retry:
            output.write("Det afbrudte build bevares i " + str(FAILED_BASE) + ". Et nyt build forsøges én gang.\n")
        output.write("Start kun den private DEV-BFF og HTTPS-testport på localhost. "
                     "Skriv GODKEND for at fortsætte: ")
        output.flush()
        ready, _, _ = select.select([answer], [], [], 120)
        require(ready and answer.readline(64).strip() == "GODKEND", "Owner did not confirm activation")


def build(archive):
    """Build the pinned offline environment at its final root-owned path."""
    ROOT.mkdir(mode=0o755, parents=True)
    for path in (BASE, BASE / "releases", ROOT):
        path.chmod(0o755)
    with tarfile.open(fileobj=io.BytesIO(archive), mode="r:gz") as package:
        items = package.getmembers()
        require(len(items) == 32 and all(item.isfile() for item in items),
                "Unexpected archive layout")
        package.extractall(ROOT, filter="data")
    for path in ROOT.rglob("*"):
        path.chmod(0o755 if path.is_dir() else 0o644)
    manifest = json.loads((ROOT / "manifest.json").read_bytes())
    require(manifest["application_git_commit"] == RELEASE
            and all(sha((ROOT / name).read_bytes()) == expected
                    for name, expected in manifest["files"].items()), "Extracted package differs")
    venv = ROOT / ".venv"
    python = venv / "bin/python"
    cmd("/usr/bin/python3", "-I", "-m", "venv", str(venv), timeout=90)
    wheels = tuple(map(str, sorted((ROOT / "wheels").glob("*.whl"))))
    require(len(wheels) == 13, "Unexpected offline wheel count")
    cmd(str(python), "-I", "-m", "pip", "install", "--no-index", "--no-deps", *wheels, timeout=90)
    for path in venv.rglob("*"):
        if not path.is_symlink():
            info = path.stat()
            path.chmod(0o755 if path.is_dir() or info.st_mode & 0o100 else 0o644)
    venv.chmod(0o755)
    cmd("/usr/sbin/runuser", "-u", ACTOR, "--", str(python), "-I", "-m", "pip", "check")
    print("M01_PRIVATE_BFF_SERVICE_ACCOUNT_DEPENDENCIES_PASS", flush=True)


def local_cert():
    """Issue one localhost certificate, export only the public CA, and discard its key."""
    ca = ATTEMPT / "ca.crt"
    ca_key = ATTEMPT / "ca.key"
    leaf_key = ATTEMPT / "origin.key"
    req = ATTEMPT / "origin.csr"
    leaf = ATTEMPT / "origin.crt"
    ext = ATTEMPT / "origin.ext"
    publish(ext, b"subjectAltName=DNS:school-admin-dev.localhost\nextendedKeyUsage=serverAuth\n")
    try:
        cmd(OPENSSL, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj",
            "/CN=Sumlaude private DEV browser test CA", "-addext", "basicConstraints=critical,CA:TRUE",
            "-addext", "keyUsage=critical,keyCertSign", "-keyout", str(ca_key), "-out", str(ca))
        cmd(OPENSSL, "req", "-new", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=" + QA_HOST,
            "-keyout", str(leaf_key), "-out", str(req))
        cmd(OPENSSL, "x509", "-req", "-days", "1", "-in", str(req), "-CA", str(ca),
            "-CAkey", str(ca_key), "-CAcreateserial", "-extfile", str(ext), "-out", str(leaf))
        return ca.read_bytes(), leaf.read_bytes(), leaf_key.read_bytes()
    finally:
        ca_key.unlink(missing_ok=True)
        leaf_key.unlink(missing_ok=True)


def credential_files():
    """Keep S03's existing environment in place and produce only the new secret files."""
    env_fields(CONF / "db.env", ("SUMLAUDE_SCHOOL_ADMIN_DSN", "SUMLAUDE_SCHOOL_ADMIN_KEY_HEX"))
    pending = env_fields(CONF / "identity-session-db.env.pending", (
        "IDENTITY_PG_DATABASE", "IDENTITY_PG_USER", "IDENTITY_PG_PASSWORD", "IDENTITY_PG_HOST", "IDENTITY_PG_PORT"))
    require(pending["IDENTITY_PG_DATABASE"] == pending["IDENTITY_PG_USER"] == "m01_school_admin_dev_identity"
            and pending["IDENTITY_PG_HOST"] == "127.0.0.1" and pending["IDENTITY_PG_PORT"] == "5432"
            and re.fullmatch(r"[A-Za-z0-9_-]{48,128}", pending["IDENTITY_PG_PASSWORD"]),
            "Session database scope or password format differs")
    secret = json.loads(read(KEYCLOAK / "credentials.json", 1000, 0o600, 16384))["client_secret"]
    require(isinstance(secret, str) and re.fullmatch(r"[A-Za-z0-9_-]{24,256}", secret),
            "Pilot client secret format differs")
    pending["DJANGO_SECRET_KEY"] = secrets.token_urlsafe(64)
    pending["TOKEN_FERNET_KEY"] = base64.urlsafe_b64encode(secrets.token_bytes(32)).decode()
    identity = "".join(f"{key}={value}\n" for key, value in pending.items()).encode()
    return identity, f"OIDC_CLIENT_SECRET={secret}\n".encode()


def probe():
    """Require real trusted HTTPS to the new BFF anonymous-session endpoint."""
    for _ in range(15):
        try:
            result = cmd("/usr/bin/curl", "-q", "--fail", "--silent", "--noproxy", "*",
                         "--cacert", str(CA_PATH), "--max-time", "3",
                         "--resolve", f"{QA_HOST}:{QA_PORT}:127.0.0.1", ORIGIN + "/auth/session")
            require(json.loads(result) == {"authenticated": False}, "Unexpected BFF anonymous response")
            return
        except Hold:
            time.sleep(0.4)
    raise Hold("Loopback BFF HTTPS readiness failed")


def unit_properties(name=UNIT):
    """Check only the effective service selection and process scope."""
    fields = ("FragmentPath", "DropInPaths", "User", "Group", "MainPID", "ControlGroup", "ActiveState")
    text = cmd(SYSTEMCTL, "show", name, *("-p" + field for field in fields))
    return dict(line.split("=", 1) for line in text.splitlines())


def check_effective_unit():
    """Require the published unit and refuse inherited or unit-specific drop-ins."""
    selected = unit_properties()
    listener = unit_properties(SOCKET_UNIT)
    require(selected.get("FragmentPath") == str(UNIT_PATH) and selected.get("DropInPaths") == ""
            and selected.get("User") == selected.get("Group") == ACTOR
            and listener.get("FragmentPath") == str(SOCKET_UNIT_PATH) and listener.get("DropInPaths") == "",
            "Effective systemd service or socket differs")


def service_bytes():
    """Keep the reviewed unit and change only its local socket transport."""
    data = (ROOT / "services/identity/sumlaude-school-admin-dev.service.review").read_bytes()
    binding = b"--bind 127.0.0.1:18740"
    require(data.count(binding) == 1 and data.count(b"[Unit]\n") == 1, "Unexpected packaged unit shape")
    return data.replace(binding, b"--bind unix:/run/m01-school-admin-bff.sock").replace(
        b"[Unit]\n", b"[Unit]\nRequires=sumlaude-school-admin-dev.socket\n"
        b"After=sumlaude-school-admin-dev.socket\n")


def verify_socket():
    """Require the root-owned systemd socket before routing any traffic to it."""
    info = SOCKET_PATH.lstat()
    require(stat.S_ISSOCK(info.st_mode) and info.st_uid == 0
            and info.st_gid == grp.getgrnam("www-data").gr_gid
            and stat.S_IMODE(info.st_mode) == 0o660 and unit_properties(SOCKET_UNIT).get("ActiveState") == "active",
            "BFF socket custody differs")


def recover(installed, unit_started, reload_attempted):
    """Detach the approval and route independently of a failed service stop."""
    owned = dict(installed)
    failed = []

    def unlink_owned(path):
        """Remove only the file created by this operation with exact bytes."""
        if path in owned:
            require(sha(path.read_bytes()) == owned[path], "Installed path differs on recovery")
            path.unlink()
            owned.pop(path)

    def action(work):
        """Attempt all containment actions even when one fails."""
        try:
            work()
        except Exception:
            failed.append(True)

    action(lambda: unlink_owned(CONF / "owner-approved-go"))
    action(lambda: unlink_owned(NGINX_PATH))
    if reload_attempted:
        def route_off():
            """Reload and prove the added listener has disappeared."""
            cmd(NGINX, "-t", "-q")
            cmd(SYSTEMCTL, "reload", "nginx.service")
            for _ in range(15):
                if not cmd("/usr/bin/ss", "-H", "-ltn", "( sport = :18444 )"):
                    return
                time.sleep(0.3)
            raise Hold("HTTPS test listener still active after rollback")
        action(route_off)
    if unit_started:
        def service_off():
            """Stop just this service and verify its resulting runtime state."""
            cmd(SYSTEMCTL, "stop", UNIT, SOCKET_UNIT, timeout=45)
            require(all(unit_properties(name).get("ActiveState") in ("inactive", "failed")
                        for name in (UNIT, SOCKET_UNIT)) and not os.path.lexists(SOCKET_PATH),
                    "BFF stop could not be verified")
        action(service_off)
    if failed:
        print("M01_PRIVATE_BFF_RECOVERY_UNVERIFIED", file=sys.stderr)
        return
    for path in reversed(tuple(owned)):
        action(lambda: unlink_owned(path))
    if UNIT_PATH in dict(installed):
        action(lambda: cmd(SYSTEMCTL, "daemon-reload"))
    if failed:
        print("M01_PRIVATE_BFF_RECOVERY_UNVERIFIED", file=sys.stderr)


def sync_directory(path):
    """Persist the once-only attempt record and the backup rename in order."""
    fd = os.open(path, os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def activate(archive, retry):
    """Install only the scoped targets and roll them back if readiness fails."""
    if retry:
        verify_failed_build(archive)
        require(not os.path.lexists(FAILED_BASE), "Prior BFF build was already retained")
        publish(ATTEMPT / "build-retry", (ARCHIVE_SHA + "\n").encode())
        sync_directory(ATTEMPT)
        BASE.rename(FAILED_BASE)
        FAILED_BASE.chmod(0o700)
        sync_directory(BASE.parent)
    else:
        ATTEMPT.mkdir(mode=0o700)
        publish(ATTEMPT / "attempt", (ARCHIVE_SHA + "\n").encode())
    installed = []
    unit_started = False
    reload_attempted = False

    def add(path, data, mode=0o600):
        """Track only files created by this operation for failure cleanup."""
        publish(path, data, mode)
        installed.append((path, sha(data)))

    try:
        build(archive)
        identity, oidc = credential_files()
        ca, cert, key = local_cert()
        add(CA_PATH, ca, 0o444)
        add(CONF / "identity.env", identity)
        add(CONF / "oidc.env", oidc)
        add(CONF / "qa-origin.crt", cert)
        add(CONF / "qa-origin.key", key)
        add(UNIT_PATH, service_bytes(), 0o644)
        add(SOCKET_UNIT_PATH, SOCKET_CONFIG, 0o644)
        active_admissions()
        add(CONF / "owner-approved-go", (ARCHIVE_SHA + "\n").encode())
        cmd(SYSTEMCTL, "daemon-reload")
        check_effective_unit()
        unit_started = True
        cmd(SYSTEMCTL, "start", UNIT, timeout=45)
        verify_socket()
        add(NGINX_PATH, PROXY.encode(), 0o644)
        cmd(NGINX, "-t", "-q")
        reload_attempted = True
        cmd(SYSTEMCTL, "reload", "nginx.service")
        probe()
        verify_socket()
        cmd(SYSTEMCTL, "is-active", UNIT)
        publish(ATTEMPT / "verified", (ARCHIVE_SHA + "\n").encode())
    except BaseException:
        recover(installed, unit_started, reload_attempted)
        raise
    print("M01_PRIVATE_BFF_HTTPS_READY")


def main():
    """Run the attended root activation on the one authorized DEV host."""
    try:
        require(os.geteuid() == 0 and sys.flags.isolated and sys.flags.dont_write_bytecode
                and socket.gethostname().split(".")[0] == HOST, "Requires isolated local root on truexdevelopment")
        os.umask(0o077)
        fd = os.open(CONF, os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            archive, retry = preflight()
            confirm(retry)
            activate(archive, retry)
        finally:
            os.close(fd)
    except Hold as error:
        print("M01_PRIVATE_BFF_HOLD: " + str(error), file=sys.stderr)
        return 1
    except Exception as error:
        print("M01_PRIVATE_BFF_HOLD: " + type(error).__name__, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
