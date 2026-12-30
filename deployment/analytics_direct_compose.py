"""File: deployment/analytics_direct_compose.py

Purpose: Share one ordinary Analytics digest-switch implementation between
    the dedicated DEV pilot and the proposed PROD single-slot adapter.
    Neither provisions networks, databases, credentials or ingress.
Related: analytics_direct_release.py, analytics_direct_admission.py,
    analytics_direct_pilot_preflight.py,
    runtime/dev/analytics.compose.direct-pilot.yaml,
    runtime/prod/analytics.compose.private.yaml and docker_runtime.py.
Requires a separately installed and approved admission flow and functional
probe. The adapter never pulls images, exposes a route or accepts CLI input.
"""
from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import re
import socket
import stat

from .analytics_direct_pilot_preflight import (
    HOST as DEV_HOST, PROJECT as DEV_PROJECT, SERVICE as DEV_SERVICE,
    ROOTLESS_SOCKET as DEV_SOCKET,
)
from .analytics_direct_pilot_probe import PilotFixture, _run_pilot_probe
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


# Section 1: Fixed environment-specific custody; no request selects a target.
DEV_UID = DEV_GID = 991
DEV_COMPOSE = Path(__file__).absolute().parent / "runtime/dev/analytics.compose.direct-pilot.yaml"
DEV_BASE = DEV_COMPOSE.with_name("analytics.compose.review.yaml")
DEV_COMPOSE_SHA256 = "c06eb1a1f6b9bff17517494f7abf39b165fab43c2348b3c094dfd63b51a4c662"
DEV_BASE_SHA256 = "21096c6cf2f3e844af1075cee03b7ab6880a416735aaa0aec2ce5d89264569f6"
DEV_DOCKER = ("/usr/bin/docker", "--host", "unix:///run/user/991/docker.sock")
DEV_ENVIRONMENT = {
    "PATH": "/usr/bin:/bin", "HOME": "/var/lib/omnilyzer/deployment/rootless-home",
    "XDG_RUNTIME_DIR": "/run/user/991", "LC_ALL": "C",
}


def _require_template(template: Path, digest: str) -> None:
    """Require root custody of every path component and the reviewed bytes."""
    for path in (*template.parents, template):
        info = path.lstat()
        expected = stat.S_ISREG if path == template else stat.S_ISDIR
        if not expected(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            raise DirectReleaseHold("Analytics Compose template lacks protected custody")
    if hashlib.sha256(template.read_bytes()).hexdigest() != digest:
        raise DirectReleaseHold("Analytics Compose template differs from reviewed bytes")


def _require_prod_runtime() -> None:
    """Require the existing dedicated rootless endpoint and exact protected template."""
    if socket.gethostname().split(".")[0] != HOST or os.geteuid() != UID or os.getegid() != GID:
        raise DirectReleaseHold("exact Analytics PROD rootless runtime required")
    endpoint = SOCKET.lstat()
    if not stat.S_ISSOCK(endpoint.st_mode) or endpoint.st_uid != UID:
        raise DirectReleaseHold("Analytics PROD Docker endpoint mismatch")
    _require_template(COMPOSE, COMPOSE_SHA256)


def _require_dev_runtime() -> None:
    """Require the reviewed DEV service identity, socket and both Compose inputs."""
    if (
        socket.gethostname().split(".")[0] != DEV_HOST
        or os.geteuid() != DEV_UID or os.getegid() != DEV_GID
    ):
        raise DirectReleaseHold("exact Analytics DEV pilot rootless runtime required")
    endpoint = DEV_SOCKET.lstat()
    if (
        not stat.S_ISSOCK(endpoint.st_mode) or endpoint.st_uid != DEV_UID
        or endpoint.st_gid != DEV_GID or stat.S_IMODE(endpoint.st_mode) != 0o1660
    ):
        raise DirectReleaseHold("Analytics DEV pilot Docker endpoint mismatch")
    _require_template(DEV_BASE, DEV_BASE_SHA256)
    _require_template(DEV_COMPOSE, DEV_COMPOSE_SHA256)


@dataclass(frozen=True, slots=True)
class _ComposeScope:
    """Internal fixed command inputs; never built from a remote release request."""

    docker: tuple[str, ...]
    template: Path
    project: str
    service: str
    profile: str
    image_variables: tuple[str, ...]
    environment: dict[str, str]


# Section 2: Share identity verification, bounded switch and probe logic.
class _FixedAnalyticsCompose:
    """Operate one locally installed Analytics service after trusted admission."""

    @property
    def stage(self) -> str:
        """A concrete adapter must provide a fixed target stage."""
        raise NotImplementedError

    def _scope(self) -> _ComposeScope:
        """A concrete adapter supplies only its installed static scope."""
        raise NotImplementedError

    def _require_runtime(self) -> None:
        """A concrete adapter must verify its own host and source custody."""
        raise NotImplementedError

    def __init__(self, functional_probe: Callable[[str], bool]) -> None:
        """Require a probe scoped to the given container and its own authentication."""
        self._functional_probe = functional_probe
        self._runner = SubprocessCommandRunner()
        self._accepted: tuple[str, str, str] | None = None

    def _docker(self, *args: str, image: str = "", timeout: float = 15) -> str:
        """Run bounded argv against the fixed rootless socket with a closed environment."""
        self._require_runtime()
        scope = self._scope()
        result = self._runner.run(
            (*scope.docker, *args), cwd=scope.template.parent,
            environment={**scope.environment, **dict.fromkeys(scope.image_variables, image)},
            timeout=timeout,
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
        scope = self._scope()
        container = self._docker(
            "ps", "--all", "--no-trunc", "--filter", f"label=com.docker.compose.project={scope.project}",
            "--filter", f"label=com.docker.compose.service={scope.service}", "--format", "{{.ID}}",
        )
        if re.fullmatch(r"[0-9a-f]{64}", container) is None:
            raise DirectReleaseHold("exactly one Analytics target container required")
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
        scope = self._scope()
        self._docker(
            "compose", "--project-name", scope.project, "--project-directory",
            str(scope.template.parent), "--env-file", "/dev/null", "-f",
            str(scope.template), "--profile", scope.profile, "up",
            "--detach", "--no-deps", "--no-build", "--pull", "never", scope.service,
            image=image, timeout=90,
        )

    def check(self, expected_digest: str) -> bool:
        """Check the exact digest and container before and after the functional probe."""
        self._accepted = None
        observed = self._observe()
        container, digest, status = observed
        if (
            digest == validate_digest(expected_digest)
            and status == "running"
            and self._functional_probe(container) is True
            and self._observe() == observed
        ):
            self._accepted = observed
            return True
        return False


# Section 3: No automatic activation. Each adapter retains its own host guard.
class AnalyticsProdCompose(_FixedAnalyticsCompose):
    """Proposed PROD single-slot adapter; inactive-slot acceptance is still required."""

    @property
    def stage(self) -> str:
        """Bind every invocation to PROD, not the DEV approval namespace."""
        return "prod"

    def _scope(self) -> _ComposeScope:
        """Retain the existing reviewed PROD inputs without any new target option."""
        return _ComposeScope(
            DOCKER, COMPOSE, PROJECT, SERVICE, "blue", ("ANALYTICS_PROD_IMAGE",), ENVIRONMENT,
        )

    def _require_runtime(self) -> None:
        """Preserve the exact original PROD host guard."""
        _require_prod_runtime()


class AnalyticsDevPilotCompose(_FixedAnalyticsCompose):
    """Source-only adapter for ordinary updates to an already accepted DEV pilot.

    No first installation, policy signer, credential or network is created.
    This class is not wired to a CLI, service or workflow. An independently
    reviewed installation, trusted functional probe and separate pilot GO are
    required before any real use; the existing Task014 HOLD is unchanged.
    """

    @property
    def stage(self) -> str:
        """Bind this adapter to DEV approvals only."""
        return "dev"

    def _scope(self) -> _ComposeScope:
        """Use only the isolated pilot project, including inherited image inputs."""
        return _ComposeScope(
            DEV_DOCKER, DEV_COMPOSE, DEV_PROJECT, DEV_SERVICE, "pilot",
            ("ANALYTICS_DIRECT_PILOT_IMAGE", "ANALYTICS_BLUE_IMAGE", "ANALYTICS_GREEN_IMAGE"),
            DEV_ENVIRONMENT,
        )

    def _require_runtime(self) -> None:
        """Use the fixed DEV host and two immutable Compose files."""
        _require_dev_runtime()

    def require_probed_container(self, digest: str) -> None:
        """Bind publication to the same running container that passed the probe."""
        if (
            self._accepted is None or self._accepted[1] != validate_digest(digest)
            or self._observe() != self._accepted
        ):
            raise DirectReleaseHold("DEV acceptance container changed")

    @classmethod
    def with_fixture(cls, fixture: PilotFixture) -> AnalyticsDevPilotCompose:
        """Bind the actual product smoke test to this fixed pilot adapter.

        A separately approved installation must supply an isolated, seeded
        synthetic account and dataset. No live credentials are obtained here.
        """
        if type(fixture) is not PilotFixture:
            raise DirectReleaseHold("synthetic fixture required")
        fixture.validate()

        def probe(container: str) -> bool:
            """Reject another service before entering the exact candidate."""
            observed = runtime._observe()
            if observed[0] != container or observed[2] != "running":
                raise DirectReleaseHold("pilot container changed before functional probe")
            runtime._require_runtime()
            return _run_pilot_probe(DEV_DOCKER, container, fixture, DEV_ENVIRONMENT)

        runtime = cls(probe)
        return runtime
