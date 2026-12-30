"""File: deployment/analytics_direct_pilot_preflight.py

Purpose: Check the short Analytics DEV pilot profile and host prerequisites.
Related: runtime/dev/analytics.compose.direct-pilot.yaml,
    analytics_direct_admission.py, analytics_direct_release.py and ADR 0012.
This preflight does not read secrets, connect to Docker, access registries,
    verify a release signature or authorize a deployment.
"""
from __future__ import annotations

from copy import deepcopy
import json
import os
from pathlib import Path
import re
import socket
import stat
import subprocess
import sys


PROJECT = "omnilyzer-analytics-direct-pilot"
SERVICE = "analytics-pilot"
NETWORK = "omnilyzer-analytics-backend-direct-pilot"
HOST = "omnilyzerdev"
PORT = 3147
STATE = Path("/var/lib/omnilyzer/deployment/analytics/direct-pilot")
# The root-owned outer custody and UID991-owned transaction journal are distinct.
JOURNAL = STATE / "journal"
TRUST = Path("/etc/omnilyzer/deployment/dev/analytics-direct-pilot")
ROOTLESS_SOCKET = Path("/run/user/991/docker.sock")
SECRET_NAMES = (
    "COLLECTOR_DATABASE_URL", "DATABASE_URL", "JWT_REFRESH_SECRET", "JWT_SECRET",
)
RUNTIME = Path(__file__).resolve().parent / "runtime/dev"
IMAGE_PREFIX = "oci-dev.omnilyzer.ai/omnilyzer/analytics@"
DIGEST = re.compile(r"sha256:[0-9a-f]{64}\Z")


def _render(config: str, profile: str, image: str) -> dict:
    """Render only local Compose source with a closed, credential-free environment."""
    result = subprocess.run(
        ("/usr/libexec/docker/cli-plugins/docker-compose", "--env-file", "/dev/null",
         "-f", str(RUNTIME / config), "--profile", profile, "config", "--format", "json"),
        cwd=RUNTIME, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        env={
            "PATH": "/usr/bin:/bin", "LC_ALL": "C", "HOME": "/",
            "DOCKER_CONFIG": "/proc/self", "DOCKER_HOST": "unix:///dev/null",
            "ANALYTICS_DIRECT_PILOT_IMAGE": image,
            # Compose interpolates the inherited source before applying the override.
            "ANALYTICS_BLUE_IMAGE": image, "ANALYTICS_GREEN_IMAGE": image,
        },
        timeout=10, check=True,
    )
    return json.loads(result.stdout)


def verify_rendered_profile(base: dict, pilot: dict, image: str) -> None:
    """Allow only the reviewed changes from the Analytics DEV service template."""
    expected_service = deepcopy(base["services"]["analytics-blue"])
    expected_service.update(
        image=image, profiles=["pilot"], pull_policy="never", restart="no",
        ports=[{"mode": "ingress", "host_ip": "127.0.0.1", "target": 3000,
                "published": str(PORT), "protocol": "tcp"}],
    )
    expected_secrets = {
        "ANALYTICS_" + name: {
            "name": PROJECT + "_ANALYTICS_" + name,
            "file": str(STATE / "secrets" / name),
        }
        for name in SECRET_NAMES
    }
    if (
        set(pilot) != {"name", "services", "networks", "secrets"}
        or pilot["name"] != PROJECT or pilot["services"] != {SERVICE: expected_service}
        or pilot["networks"] != {
            "analytics_backend": {"name": NETWORK, "ipam": {}, "external": True},
        }
        or pilot["secrets"] != expected_secrets
    ):
        raise ValueError("rendered profile exceeds the dedicated Analytics DEV pilot")


def render_review(digest: str) -> dict:
    """Verify exact private Compose wiring without opening the daemon socket."""
    if not DIGEST.fullmatch(digest):
        raise ValueError("exact Analytics OCI SHA256 required")
    image = IMAGE_PREFIX + digest
    base = _render("analytics.compose.review.yaml", "blue", image)
    pilot = _render("analytics.compose.direct-pilot.yaml", "pilot", image)
    verify_rendered_profile(base, pilot, image)
    return {
        "rendered_profile": "verified",
        "image_reference": image,
        "bind": f"127.0.0.1:{PORT}",
        "scope": "compose-configuration-only",
    }


def _metadata(path: Path, kind, owner: int, *, exact_mode: int | None = None) -> str:
    """Observe only ownership and type, distinguishing inaccessible from missing."""
    try:
        observed = path.lstat()
    except PermissionError:
        return "inaccessible"
    except FileNotFoundError:
        return "missing"
    if not kind(observed.st_mode) or observed.st_uid != owner:
        return "invalid"
    if exact_mode is not None and stat.S_IMODE(observed.st_mode) != exact_mode:
        return "invalid"
    if not stat.S_ISSOCK(observed.st_mode) and observed.st_mode & 0o022:
        return "invalid"
    return "present"


def host_review() -> dict:
    """Check visible DEV pilot prerequisites, without an activation decision."""
    if socket.gethostname().split(".")[0] != HOST:
        raise ValueError("expected omnilyzerdev host")
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as client:
        client.settimeout(1)
        port = "in-use" if client.connect_ex(("127.0.0.1", PORT)) == 0 else "no-listener-detected"
    return {
        "host": HOST,
        "release_decision": "HOLD",
        "pilot_port": port,
        "rootless_socket": _metadata(ROOTLESS_SOCKET, stat.S_ISSOCK, 991),
        "pilot_custody": _metadata(STATE, stat.S_ISDIR, 0),
        "pilot_journal": _metadata(JOURNAL, stat.S_ISDIR, 991, exact_mode=0o700),
        "pilot_secret_directory": _metadata(STATE / "secrets", stat.S_ISDIR, 0),
        "dev_policy_signers": _metadata(TRUST / "target-allowed-signers", stat.S_ISREG, 0),
        "dev_receipt_signers": _metadata(TRUST / "receipt-allowed-signers", stat.S_ISREG, 0),
    }


def main() -> int:
    """Expose only the two read-only checks."""
    try:
        if sys.argv[1:] == ["host-review"]:
            result = host_review()
        elif len(sys.argv) == 3 and sys.argv[1] == "render-review":
            result = render_review(sys.argv[2])
        else:
            raise ValueError("expected host-review or render-review DIGEST")
    except (OSError, ValueError, KeyError, subprocess.SubprocessError):
        print("ANALYTICS_DIRECT_PILOT_PREFLIGHT_HOLD", file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
