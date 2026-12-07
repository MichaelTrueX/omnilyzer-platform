"""File: services/identity/ops/school_admin_dev_tailnet_install.py
Purpose: Install one HTTPS virtual host in the existing truexdevelopment Nginx.
Related: school_admin_dev_tailnet.nginx.conf and the M01 operations guide.

The root operator verifies the exact configuration bytes, issues the node
certificate and tests the restricted route before declaring completion.
"""

import fcntl
import hashlib
import json
import os
from pathlib import Path
import shutil
import socket
import ssl
import stat
import subprocess
import sys
import time

# Section: Exact node, addresses, configuration and existing services.
HOST = "truexdevelopment"
NAME = HOST + ".tail52e570.ts.net"
IPV4 = "100.120.48.47"
IPV6 = "fd7a:115c:a1e0::892e:3030"
PILOT = "/realms/omnilyzer-school-admin-dev"
DISCOVERY = PILOT + "/.well-known/openid-configuration"
CONFIG_SHA = "fff82d100c2d0e6656c654dbf3d996e2e3c256314fd3b666ce6ff4bc06fee0f7"
PEERS = {
    "omnilyzerdev": ("100.108.144.83", "fd7a:115c:a1e0::7e01:90db"),
    "small-laptop": ("100.103.146.114", "fd7a:115c:a1e0::ad2e:9273"),
    "michael-ThinkPad-T480": ("100.87.7.54", "fd7a:115c:a1e0::b92e:737"),
    "sumlaude-laptop": ("100.124.187.12", "fd7a:115c:a1e0::e02e:bb0d"),
}
KEYS_SHA = "0da303edc833e34cef3e33f902f27c538b130a4185d35e2356bfff4b3cc429ca"
TLS = Path("/etc/nginx/m01-school-admin-dev-tls")
SITES = Path("/etc/nginx/sites-enabled")
SITE = SITES / "zz-m01-school-admin-dev.conf"
NGINX = "/usr/sbin/nginx"
TAILSCALE = "/usr/bin/tailscale"
SYSTEMCTL = "/usr/bin/systemctl"
EXISTING_NAMES = ("dev.omnilyzer.ai", "shs-dev.truex.dk")
ENV = {"PATH": "/usr/sbin:/usr/bin:/bin", "HOME": "/root", "LC_ALL": "C"}


def need(condition, reason):
    """Stop with a fixed diagnostic that omits keys and request contents."""
    if not condition:
        raise RuntimeError(reason)


def cmd(*arguments, timeout=15):
    """Run one explicit local command and do not echo command output."""
    result = subprocess.run(arguments, env=ENV, cwd="/", capture_output=True,
                            text=True, timeout=timeout)
    if result.returncode:
        raise RuntimeError(f"{Path(arguments[0]).name} {arguments[1]} exit {result.returncode}")
    return result.stdout.strip()


def file_sha(data):
    """Return the SHA-256 for bytes already read."""
    return hashlib.sha256(data).hexdigest()


def existing_sites():
    """Check and fingerprint certificates for two current DEV websites."""
    trust = ssl.create_default_context()
    result = {}
    for name in EXISTING_NAMES:
        with socket.create_connection(("127.0.0.1", 443), timeout=5) as raw:
            with trust.wrap_socket(raw, server_hostname=name) as tls:
                result[name] = file_sha(tls.getpeercert(binary_form=True))
    return result


def preflight(source):
    """Verify exact owner bytes, address scope and the old site health."""
    need(os.geteuid() == 0 and socket.gethostname().split(".")[0] == HOST,
         "Requires root on truexdevelopment")
    fd = os.open(source, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        need(stat.S_ISREG(os.fstat(stream.fileno()).st_mode), "Configuration must be a regular file")
        data = stream.read(16385)
    need(file_sha(data) == CONFIG_SHA, "Nginx configuration checksum differs")
    status = json.loads(cmd(TAILSCALE, "status", "--json"))
    need(status.get("Self", {}).get("DNSName", "").rstrip(".") == NAME
         and NAME in status.get("CertDomains", []), "Tailscale name or HTTPS capability differs")
    need(cmd(TAILSCALE, "ip", "-4") == IPV4 and cmd(TAILSCALE, "ip", "-6") == IPV6,
         "Tailscale address differs")
    need(json.loads(cmd(TAILSCALE, "debug", "prefs")).get("NetfilterMode") == 2,
         "Tailscale automatic netfilter mode is disabled")
    known = {peer["HostName"]: set(peer.get("TailscaleIPs", []))
             for peer in status.get("Peer", {}).values() if peer.get("HostName") in PEERS}
    for name, addresses in PEERS.items():
        need(set(addresses) == known.get(name), "An allowed Tailnet peer changed")
        for address in addresses:
            route, = json.loads(cmd("/usr/bin/ip", "-j", "route", "get", address))
            need(route.get("dev") == "tailscale0", "An allowed peer does not route through Tailscale")
    for service in ("serve", "funnel"):
        need(not json.loads(cmd(TAILSCALE, service, "status", "--json") or "{}"),
             "Existing Serve or Funnel route requires review")
    need(not os.path.lexists(SITE) and not os.path.lexists(TLS),
         "Existing pilot site or TLS material requires inspection")
    cmd(SYSTEMCTL, "is-active", "nginx.service")
    cmd(NGINX, "-t", "-q")
    need(not pilot_certificate_active(), "Pilot certificate is already served by the listener")
    return data, existing_sites()


def pilot_certificate_active():
    """Detect a browser-valid pilot certificate on the shared listener."""
    trust = ssl.create_default_context()
    with socket.create_connection(("127.0.0.1", 443), timeout=5) as raw:
        try:
            with trust.wrap_socket(raw, server_hostname=NAME):
                return True
        except ssl.SSLCertVerificationError:
            return False


def verify_rollback(old_sites):
    """Wait for fresh connections to establish that old TLS routing has returned."""
    for _ in range(12):
        if not pilot_certificate_active() and existing_sites() == old_sites:
            return
        time.sleep(0.5)
    raise RuntimeError("Nginx rollback did not restore the expected TLS state")


def get(path, address, source):
    """Verify real TLS and return one credential-free HTTP response."""
    ip = f"[{address}]" if ":" in address else address
    output = cmd("/usr/bin/curl", "-q", "--silent", "--show-error", "--noproxy", "*",
                 "--max-time", "5", "--tlsv1.2", "--max-filesize", "1048576",
                 "--resolve", f"{NAME}:443:{ip}", "--interface", source,
                 "--write-out", "\nM01_STATUS=%{http_code}", f"https://{NAME}{path}")
    body, status = output.rsplit("M01_STATUS=", 1)
    return int(status), body


def prove_route():
    """Require the same local issuer and keys over IPv4 and IPv6 Tailnet HTTPS."""
    for address in (IPV4, IPV6):
        for attempt in range(6):
            try:
                status, body = get(DISCOVERY, address, address)
                if status == 200:
                    break
            except RuntimeError:
                if attempt == 5:
                    raise
            time.sleep(0.5)
        need(status == 200 and json.loads(body).get("issuer") == "https://" + NAME + PILOT,
             "HTTPS discovery did not return the exact pilot issuer")
        status, body = get(PILOT + "/protocol/openid-connect/certs", address, address)
        keys = sorted(json.loads(body)["keys"], key=lambda key: key["kid"])
        digest = file_sha(json.dumps(keys, sort_keys=True, separators=(",", ":")).encode())
        need(status == 200 and digest == KEYS_SHA, "HTTPS pilot keys differ from the local receipt")
        for path in ("/admin/", "/realms/master/.well-known/openid-configuration",
                     "/realms/omnilyzer-dev/.well-known/openid-configuration", "/health"):
            need(get(path, address, address)[0] == 404, "Unexpected HTTPS route was reachable")
    need(get(DISCOVERY, "127.0.0.1", "127.0.0.1")[0] == 404,
         "The issuer answered via a non-Tailscale address")


def install(source):
    """Stage TLS material, add the exact site, and undo this site on failure."""
    config, old_sites = preflight(source)
    TLS.mkdir(mode=0o700)
    attached = False
    reload_attempted = False
    try:
        cert, key = TLS / "issuer.crt", TLS / "issuer.key"
        cmd(TAILSCALE, "cert", "--cert-file", str(cert), "--key-file", str(key),
            "--min-validity", "72h", NAME, timeout=100)
        key.chmod(0o600)
        staged = TLS / "site.conf"
        with staged.open("xb") as stream:
            stream.write(config)
            stream.flush()
            os.fsync(stream.fileno())
        os.link(staged, SITE)
        attached = True
        cmd(NGINX, "-t", "-q")
        reload_attempted = True
        cmd(SYSTEMCTL, "reload", "nginx.service")
        prove_route()
        need(existing_sites() == old_sites, "An existing TLS virtual host changed")
    except BaseException:
        try:
            if attached:
                need(SITE.read_bytes() == config, "The pilot site changed during install. Inspect before rollback")
                SITE.unlink()
            if reload_attempted:
                cmd(NGINX, "-t", "-q")
                cmd(SYSTEMCTL, "reload", "nginx.service")
                verify_rollback(old_sites)
        except BaseException:
            (TLS / "rollback-hold").touch(mode=0o600, exist_ok=False)
            raise RuntimeError("Nginx rollback unverified. Inspect the protected TLS directory")
        shutil.rmtree(TLS)
        raise
    print("M01_DEV_TAILNET_HTTPS_PASS")
    print("M01_EXISTING_NGINX_TLS_VHOSTS_PRESERVED")


def main():
    """Require the local root operator and coordinate this one site install."""
    if len(sys.argv) != 2:
        return 2
    try:
        need(os.geteuid() == 0 and socket.gethostname().split(".")[0] == HOST,
             "Requires root on truexdevelopment")
        os.umask(0o077)
        fd = os.open(SITES, os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            info = os.fstat(fd)
            need(info.st_uid == 0 and not info.st_mode & 0o022, "Unexpected Nginx site custody")
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            install(Path(sys.argv[1]))
        finally:
            os.close(fd)
    except (OSError, RuntimeError, ValueError, KeyError, subprocess.SubprocessError) as error:
        reason = str(error) if type(error) is RuntimeError else type(error).__name__
        print("M01_DEV_TAILNET_HTTPS_HOLD: " + reason, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
