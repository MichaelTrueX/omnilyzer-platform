"""File: deployment/analytics_direct_compose.py

Purpose: Apply one digest to the existing Analytics PROD single-slot Compose
    profile, without adding a service or changing network or database state.
Related: analytics_direct_release.py, runtime/prod/analytics.compose.private.yaml,
    analytics_prod_authenticated_pull.py and docker_runtime.py.
Requires a separately installed and approved admission flow and functional
probe. The adapter never pulls images, exposes a route or accepts CLI input.
"""
from __future__ import annotations

from collections.abc import Callable
import hashlib
import json
import os
from pathlib import Path
import re
import socket
import stat

from .analytics_direct_release import DirectReleaseHold
from .docker_runtime import SubprocessCommandRunner
from .policy import APPROVED_OCI_HOST, validate_digest
from .promotion import ANALYTICS_REPOSITORY


HOST = "truexmainserver"
UID = 990
GID = 982
SOCKET = Path("/run/user/990/docker.sock")
COMPOSE = Path(__file__).absolute().parent / "runtime/prod/analytics.compose.private.yaml"
COMPOSE_SHA256 = "d5dc6be8e2f34f8dca68c4e907e3c656b39a92ddd295d6ed4433f0c399f96e4b"
PROJECT = "omnilyzer-analytics-prod"
SERVICE = "analytics-blue"
IMAGE_PREFIX = f"{APPROVED_OCI_HOST}/{ANALYTICS_REPOSITORY}@"
DOCKER = ("/usr/bin/docker", "--host", "unix:///run/user/990/docker.sock")
ENVIRONMENT = {
    "PATH": "/usr/bin:/bin", "HOME": "/var/lib/omnilyzer/analytics",
    "XDG_RUNTIME_DIR": "/run/user/990", "LC_ALL": "C",
}


def _require_prod_runtime() -> None:
    """Require the existing dedicated rootless endpoint and exact protected template."""
    if socket.gethostname().split(".")[0] != HOST or os.geteuid() != UID or os.getegid() != GID:
        raise DirectReleaseHold("exact Analytics PROD rootless runtime required")
    endpoint = SOCKET.lstat()
    if not stat.S_ISSOCK(endpoint.st_mode) or endpoint.st_uid != UID:
        raise DirectReleaseHold("Analytics PROD Docker endpoint mismatch")
    for path in (*COMPOSE.parents, COMPOSE):
        info = path.lstat()
        expected = stat.S_ISREG if path == COMPOSE else stat.S_ISDIR
        if not expected(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            raise DirectReleaseHold("Analytics Compose template lacks protected custody")
    if hashlib.sha256(COMPOSE.read_bytes()).hexdigest() != COMPOSE_SHA256:
        raise DirectReleaseHold("Analytics Compose template differs from reviewed bytes")


class AnalyticsProdCompose:
    """Constrain Docker operations to the rootless Analytics service."""

    @property
    def stage(self) -> str:
        """Bind every invocation of this adapter to PROD."""
        return "prod"

    def __init__(self, functional_probe: Callable[[str], bool]) -> None:
        """Require a probe scoped to the given container and its own authentication."""
        self._functional_probe = functional_probe
        self._runner = SubprocessCommandRunner()

    def _docker(self, *args: str, image: str = "", timeout: float = 15) -> str:
        """Run bounded argv against the fixed rootless socket with a closed environment."""
        _require_prod_runtime()
        result = self._runner.run(
            (*DOCKER, *args), cwd=COMPOSE.parent,
            environment={**ENVIRONMENT, "ANALYTICS_PROD_IMAGE": image}, timeout=timeout,
        )
        if result.returncode != 0:
            raise DirectReleaseHold("fixed Analytics Docker operation failed")
        return result.stdout.strip()

    def _image_id(self, image: str) -> str:
        """Check the local immutable repository digest and return its image ID."""
        output = self._docker(
            "image", "inspect", "--format", "{{.Id}} {{json .RepoDigests}}", image,
        )
        identifier, separator, raw = output.partition(" ")
        if not separator:
            raise DirectReleaseHold("malformed local Analytics image identity")
        digests = json.loads(raw)
        if type(digests) is not list or image not in digests:
            raise DirectReleaseHold("local image lacks the approved Analytics digest")
        return validate_digest(identifier)

    def verify_images(self, candidate: str, previous: str) -> None:
        """Resolve both immutable image identities before switching a container."""
        for digest in (candidate, previous):
            self._image_id(IMAGE_PREFIX + validate_digest(digest))

    def _observe(self) -> tuple[str, str, str]:
        """Bind the sole service container and its state to a local OCI reference."""
        container = self._docker(
            "ps", "--all", "--no-trunc", "--filter", f"label=com.docker.compose.project={PROJECT}",
            "--filter", f"label=com.docker.compose.service={SERVICE}", "--format", "{{.ID}}",
        )
        if re.fullmatch(r"[0-9a-f]{64}", container) is None:
            raise DirectReleaseHold("exactly one Analytics PROD container required")
        details = self._docker(
            "container", "inspect", "--format",
            "{{.Config.Image}} {{.Image}} {{.State.Status}}", container,
        ).split()
        if len(details) != 3 or details[2] not in ("running", "exited") or not details[0].startswith(IMAGE_PREFIX):
            raise DirectReleaseHold("Analytics container identity or state mismatch")
        digest = validate_digest(details[0].removeprefix(IMAGE_PREFIX))
        if self._image_id(details[0]) != details[1]:
            raise DirectReleaseHold("Analytics container image ID differs from local signed image")
        return container, digest, details[2]

    def observed_digest(self) -> str:
        """Identify the current service image even after a known container exit."""
        return self._observe()[1]

    def activate(self, digest: str) -> None:
        """Replace only the fixed service with a locally available digest."""
        image = IMAGE_PREFIX + validate_digest(digest)
        self._docker(
            "compose", "--project-name", PROJECT, "--project-directory", str(COMPOSE.parent),
            "--env-file", "/dev/null", "-f", str(COMPOSE), "--profile", "blue", "up",
            "--detach", "--no-deps", "--no-build", "--pull", "never", SERVICE,
            image=image, timeout=90,
        )

    def check(self, expected_digest: str) -> bool:
        """Check the exact digest and container before and after the functional probe."""
        observed = self._observe()
        container, digest, status = observed
        return (
            digest == validate_digest(expected_digest)
            and status == "running"
            and self._functional_probe(container) is True
            and self._observe() == observed
        )
