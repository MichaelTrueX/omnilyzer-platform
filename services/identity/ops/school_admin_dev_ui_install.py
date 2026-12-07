"""File: services/identity/ops/school_admin_dev_ui_install.py
Purpose: Activate or roll back the exact S01 static UI on the private DEV BFF.
Related: school_admin_dev_bff_install.py and SHSLearningStudio PR #817.
"""
import fcntl
import hashlib
import json
import os
from pathlib import Path
import socket
import stat
import subprocess
import sys
import tempfile
import time

# Scope: one host, one virtual host, and three source-reviewed build files.
HOST = "truexdevelopment"
NAME = "school-admin-dev.localhost"
PORT = 18444
CONFIG = Path("/etc/nginx/sites-enabled/zz-m01-school-admin-bff.conf")
BASE = Path("/opt/sumlaude-school-admin-dev")
STATE = Path("/var/lib/sumlaude-school-admin-dev")
BACKUP = STATE / "s01-ui-nginx-preimage-0003c8e.conf"
TARGET = BASE / "s01-ui-0003c8e"
STAGE = Path("/home/trusthansen/.local/share/s01-school-admin-0003c8e-20261207")
CA = BASE / "qa-ca.crt"
ORIGINAL_SHA = "c17be9f47db1b20b0c60e30a49d02e2a81db830302319fbfb1a3f7c5547a9f28"
PLACEHOLDER = b"Private DEV API test"
ORIGINAL_LOCATION = b"""    location = /school-admin/ {
        default_type text/plain;
        return 200 "Private DEV API test";
    }
"""
FILES = {
    "index.html": ("ed9bbfbaf9dbb86078ea79f4800894dd557dbc61e20ad0f93cb09041b0818295", "text/html"),
    "index-CHH_8AVA.js": ("f6f20936c999a101d484902ee5deafc5244494f53e8e6fdcdb0e54793ab24eb1", "application/javascript"),
    "index-McM1xyLA.css": ("34b3fcad6a173297658fdc679c5ce846cdd8c36c6a9be9b8f77fc90dbfda3f94", "text/css"),
}
CSP = ("default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; "
       "base-uri 'none'; object-src 'none'; form-action 'self'; frame-ancestors 'none'")
ENV = {"PATH": "/usr/sbin:/usr/bin:/bin", "LC_ALL": "C", "HOME": "/nonexistent"}
SYSTEMCTL = "/usr/bin/systemctl"
NGINX = "/usr/sbin/nginx"


def require(test, label):
    """Abort with a bounded operator label."""
    if not test:
        raise RuntimeError(label)


def digest(data):
    """Hash the exact bytes read or served."""
    return hashlib.sha256(data).hexdigest()


def read_file(path, uid, mode, limit, expected=None):
    """Read pinned bytes from one regular-file descriptor."""
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        require(stat.S_ISREG(info.st_mode) and info.st_uid == info.st_gid == uid
                and info.st_nlink == 1 and stat.S_IMODE(info.st_mode) == mode
                and 0 < info.st_size <= limit, "FILE_CUSTODY")
        data = stream.read(limit + 1)
    require(0 < len(data) <= limit and (expected is None or digest(data) == expected), "FILE_SHA")
    return data


def location(filename):
    """Map one fixed build file to its public path within the private vhost."""
    return "/school-admin/" + ("" if filename == "index.html" else "assets/" + filename)


def ui_config(original):
    """Replace only the placeholder with three exact static routes."""
    require(digest(original) == ORIGINAL_SHA and original.count(ORIGINAL_LOCATION) == 1, "PREIMAGE")
    blocks = ["""    location = /school-admin/ {
        rewrite ^ /school-admin/index.html last;
    }
"""]
    for filename, (_, content_type) in FILES.items():
        index = filename == "index.html"
        path = "/school-admin/index.html" if index else location(filename)
        access = "internal; " if index else ""
        blocks.append(f"""    location = {path} {{
        {access}types {{ }}
        default_type {content_type};
        alias {TARGET / filename};
        add_header Content-Security-Policy "{CSP}" always;
        add_header Cache-Control "no-store" always;
        add_header Referrer-Policy "same-origin" always;
        add_header X-Content-Type-Options "nosniff" always;
    }}
""")
    return original.replace(ORIGINAL_LOCATION, "".join(blocks).encode(), 1)


def run(*argv):
    """Run a pinned OS command without forwarding unreviewed output."""
    result = subprocess.run(argv, capture_output=True, timeout=20, env=ENV, cwd="/")
    require(result.returncode == 0, "LOCAL_COMMAND")
    return result.stdout


def fetch(path):
    """Check the real loopback origin with its existing trusted DEV CA."""
    raw = run("/usr/bin/curl", "-q", "--fail", "--silent", "--noproxy", "*", "--max-time", "5",
              "--http1.1", "--cacert", str(CA), "--resolve", f"{NAME}:{PORT}:127.0.0.1",
              "-D", "-", f"https://{NAME}:{PORT}" + path)
    header, sep, body = raw.partition(b"\r\n\r\n")
    require(sep and header.startswith(b"HTTP/1.1 200 "), "HTTP_RESPONSE")
    fields = {}
    for line in header.split(b"\r\n")[1:]:
        key, _, value = line.partition(b":")
        fields[key.lower()] = value.strip()
    return fields, body


def bff_health():
    """Validate the anonymous BFF response independently of static content."""
    _, session = fetch("/auth/session")
    require(json.loads(session) == {"authenticated": False}, "BFF_SESSION")


def health(installed, check_bff=True):
    """Prove the exact static response and optionally the BFF session route."""
    if check_bff:
        bff_health()
    if not installed:
        require(fetch("/school-admin/")[1] == PLACEHOLDER, "PLACEHOLDER_HTTP")
        return
    for filename, (expected, content_type) in FILES.items():
        headers, body = fetch(location(filename))
        require(digest(body) == expected
                and headers.get(b"content-type", b"").split(b";", 1)[0] == content_type.encode()
                and headers.get(b"content-security-policy") == CSP.encode()
                and headers.get(b"cache-control") == b"no-store", "STATIC_HTTP")


def custody(path, mode):
    """Require the expected root-owned directory before writing inside it."""
    info = path.lstat()
    require(stat.S_ISDIR(info.st_mode) and info.st_uid == info.st_gid == 0
            and stat.S_IMODE(info.st_mode) == mode, "DIRECTORY_CUSTODY")


def sync_directory(path):
    """Persist the protected directory entry containing the replaced file."""
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def replace_file(path, data, mode):
    """Publish through a temporary file in the same directory."""
    with tempfile.NamedTemporaryFile(dir=path.parent, prefix=".s01-ui-", delete=False) as stream:
        temp = Path(stream.name)
    try:
        with temp.open("wb") as stream:
            os.fchmod(stream.fileno(), mode)
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temp, path)
        sync_directory(path.parent)
    finally:
        temp.unlink(missing_ok=True)


def stage_assets():
    """Verify all staged bytes and publish one root-owned build directory."""
    files = {name: read_file(STAGE / name, 1000, 0o400, 262144, sha)
             for name, (sha, _) in FILES.items()}
    if os.path.lexists(TARGET):
        custody(TARGET, 0o755)
        require({file.name for file in TARGET.iterdir()} == set(FILES), "ASSET_INVENTORY")
        for name, (sha, _) in FILES.items():
            read_file(TARGET / name, 0, 0o644, 262144, sha)
        return
    with tempfile.TemporaryDirectory(dir=BASE, prefix=".s01-ui-") as folder:
        root = Path(folder)
        staged = root / "site"
        staged.mkdir()
        staged.chmod(0o755)
        for name, data in files.items():
            replace_file(staged / name, data, 0o644)
        staged.rename(TARGET)
        sync_directory(BASE)


def reload_and_check(installed, check_bff):
    """Reload a validated Nginx config and wait for the expected response."""
    run(SYSTEMCTL, "reload", "nginx.service")
    for attempt in range(6):
        try:
            health(installed, check_bff)
            return
        except (RuntimeError, ValueError):
            if attempt == 5:
                raise
            time.sleep(0.4)


def ready(apply):
    """Require the private listener and, for activation, the running BFF."""
    run(SYSTEMCTL, "is-active", "--quiet", "nginx.service")
    if apply:
        for unit in ("sumlaude-school-admin-dev.service", "sumlaude-school-admin-dev.socket"):
            run(SYSTEMCTL, "is-active", "--quiet", unit)
    bound = run("/usr/bin/ss", "-H", "-ltn", "( sport = :18444 )").splitlines()
    require(len(bound) == 1 and bound[0].split()[3] == b"127.0.0.1:18444", "LOOPBACK")
    run(NGINX, "-t", "-q")


def switch(current, desired, apply):
    """Switch owned bytes and restore the previous runtime on failure."""
    require(read_file(CONFIG, 0, 0o644, 65536) == current, "CONFIG_CHANGED")
    reload_attempted = False
    try:
        replace_file(CONFIG, desired, 0o644)
        run(NGINX, "-t", "-q")
        reload_attempted = True
        reload_and_check(apply, check_bff=apply)
    except (Exception, KeyboardInterrupt):
        original = read_file(CONFIG, 0, 0o644, 65536)
        if original == current:
            raise
        require(original == desired, "ROLLBACK_CONFIG_DRIFT")
        try:
            replace_file(CONFIG, current, 0o644)
            if reload_attempted:
                run(NGINX, "-t", "-q")
                reload_and_check(not apply, check_bff=False)
            else:
                health(not apply, check_bff=False)
        except (Exception, KeyboardInterrupt):
            raise RuntimeError("ROLLBACK_UNVERIFIED") from None
        raise RuntimeError("CHANGE_FAILED_PREVIOUS_ROUTE_RESTORED") from None


def operate(rollback):
    """Keep one verified preimage and require attended approval for either direction."""
    ready(not rollback)
    current = read_file(CONFIG, 0, 0o644, 65536)
    if rollback:
        preimage = read_file(BACKUP, 0, 0o600, 65536, ORIGINAL_SHA)
        require(current == ui_config(preimage), "ROLLBACK_NOT_APPLIED_OR_DRIFT")
    else:
        preimage = current
        require(digest(preimage) == ORIGINAL_SHA, "PREIMAGE")
        for name, (sha, _) in FILES.items():
            read_file(STAGE / name, 1000, 0o400, 262144, sha)
    updated = ui_config(preimage)
    if not rollback:
        health(False)
    print("S01_PRIVATE_UI_PREFLIGHT_PASS", flush=True)
    direction = "Gendan QA-landingssiden" if rollback else "Aktivér den testede S01-side"
    require(input(direction + " kun på den private DEV-rute. Skriv GODKEND: ").strip() == "GODKEND",
            "CONFIRMATION")
    ready(not rollback)
    if not rollback:
        stage_assets()
        if os.path.lexists(BACKUP):
            read_file(BACKUP, 0, 0o600, 65536, ORIGINAL_SHA)
        else:
            replace_file(BACKUP, preimage, 0o600)
    switch(current, preimage if rollback else updated, not rollback)
    print("S01_PRIVATE_UI_ROLLBACK_PASS" if rollback else "S01_PRIVATE_UI_HTTPS_READY", flush=True)
    if rollback:
        try:
            bff_health()
        except (RuntimeError, ValueError, subprocess.SubprocessError):
            print("S01_PRIVATE_UI_BFF_UNAVAILABLE", flush=True)


def main():
    """Require the isolated root interpreter on the exact host and lock local state."""
    try:
        require(os.geteuid() == 0 and sys.flags.isolated and sys.flags.dont_write_bytecode
                and socket.gethostname() == HOST and sys.stdin.isatty() and sys.stdout.isatty()
                and sys.argv[1:] in ([], ["rollback"]), "OPERATOR")
        os.umask(0o077)
        custody(STATE, 0o700)
        custody(BASE, 0o755)
        custody(CONFIG.parent, 0o755)
        lock = os.open(STATE, os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            operate(sys.argv[1:] == ["rollback"])
        finally:
            os.close(lock)
        return 0
    except (RuntimeError, OSError, ValueError, EOFError, subprocess.SubprocessError, KeyboardInterrupt) as error:
        detail = str(error) if isinstance(error, RuntimeError) else type(error).__name__
        print("S01_PRIVATE_UI_HOLD " + detail, file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
