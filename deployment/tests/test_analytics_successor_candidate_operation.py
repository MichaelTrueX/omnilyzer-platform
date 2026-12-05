"""File: deployment/tests/test_analytics_successor_candidate_operation.py

Purpose: Independently qualify first-successor rootless green startup,
         immutable blue/green image-to-Compose mapping, and stop-only rollback
         with real sealed FD + disposable Ed25519 owner approval, synthetic
         Docker CLI and protected V2 source fixture.
Related: deployment/analytics_first_install.py,
         deployment/analytics_executor_service_config.py,
         deployment/analytics_private_registry.py,
         deployment/runtime/dev/analytics.compose.successor-ports.yaml,
         deployment/tests/test_analytics_unix_boundary.py.

Sections: closed simulated Docker runtime; real request/credential setup;
          positive private candidate, negative authority and failure rollback;
          ordinary successor blue/green Compose input and staged private
          registry pull with retained source-approved rollback contract.

The tests make NO real Docker pull, service change, network/RootlessKit route,
database mutation, release signing, privileged installation or production
deployment. Candidate startup is NOT enabled in the installed schema-2 handler.
"""
from __future__ import annotations

from contextlib import ExitStack
from dataclasses import replace
import json
from io import StringIO
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from deployment.analytics_execution import parse_analytics_successor_request
from deployment.analytics_first_install import (
    AnalyticsFirstInstallError, AnalyticsSuccessorCandidateOperation,
    _SUCCESSOR_COMPOSE_OVERLAY, _review_successor_compose_images,
)
from deployment.analytics_private_registry import AnalyticsPrivateZotPullAdapter
from deployment.docker_runtime import CommandResult, DOCKER_PREFIX
from deployment.private_registry_fd import create_sealed_credential
from deployment.private_registry_pull import scoped_private_zot_request
from deployment.tests.test_analytics_execution import (
    AnalyticsSuccessorRequestTests, EXPECTED,
)
from deployment.tests.test_analytics_private_registry import (
    first_successor_empty_active_state, make_full_successor_fd,
)
from deployment.tests.test_analytics_unix_boundary import signed_owner_fixture
from deployment.tests.test_identity import NOW
from deployment.policy import canonical_bytes


# Section 1: require precisely the existing reviewed Task014 Docker command
# syntax, a completely private Compose overlay and no arbitrary Docker verbs.
CID = "b" * 64
TOKEN = "SYNTHETIC_TASK14B_ZOT_ONLY"
NETWORK = "omnilyzer-analytics-backend-dev"
NETWORK_ID = "f" * 64


class SyntheticGreenRunner:
    """Trace exact rootless commands while never connecting to a daemon."""

    def __init__(
        self, image: str, failure: str | None = None, *,
        slot: str = "green", previous_image: str | None = None,
    ):
        """Select one private blue/green candidate and exact prior OCI."""
        from deployment.analytics_signed_release_consumer import PINNED_IMAGE
        assert slot in ("green", "blue")
        self.image = image
        self.slot = slot
        self.previous_image = PINNED_IMAGE if previous_image is None else previous_image
        self.failure = failure
        self.created = False
        self.running = False
        self.calls: list[tuple[str, ...]] = []

    def run(self, argv, *, cwd, environment, timeout):
        """Reject unauthorized command/env and project bounded Docker replies."""
        assert type(argv) is tuple and argv[0] == "/usr/bin/docker"
        assert type(timeout) is float and 0 < timeout <= 500.0
        assert TOKEN not in str(argv) and TOKEN not in str(environment)
        assert cwd.name == "dev" and cwd.parent.name == "runtime"
        if "ANALYTICS_IMAGE" in environment:
            assert set(environment) == {
                "PATH", "LANG", "ANALYTICS_IMAGE", "HOME",
            }
            assert argv[1] == "--config"
            assert argv[3:5] == DOCKER_PREFIX[3:5]
            assert argv[-3:] == ("pull", "--quiet", self.image)
            assert (Path(argv[2]) / "config.json").is_file()
            assert (Path(argv[2]) / "config.json").stat().st_mode & 0o777 == 0o600
            self.calls.append(("sealed-zot-pull", self.image))
            return CommandResult(0, "", "")

        assert argv[:len(DOCKER_PREFIX)] == DOCKER_PREFIX
        assert set(environment) == {
            "PATH", "LANG", "ANALYTICS_BLUE_IMAGE", "ANALYTICS_GREEN_IMAGE",
        }
        assert environment["ANALYTICS_" + self.slot.upper() + "_IMAGE"] == self.image
        other = "green" if self.slot == "blue" else "blue"
        assert environment["ANALYTICS_" + other.upper() + "_IMAGE"] == self.previous_image
        assert timeout <= 45.0
        parts = argv[len(DOCKER_PREFIX):]
        self.calls.append(parts)
        if parts[:2] == ("network", "inspect"):
            assert parts[-1] == NETWORK
            data = {
                "{{json .Name}}": NETWORK,
                "{{json .Id}}": (
                    "d" * 64 if self.failure == "wrong-network" else NETWORK_ID
                ),
                "{{json .Internal}}": self.failure != "public-network",
            }
            assert parts[3] in data
            return CommandResult(0, json.dumps(data[parts[3]]), "")
        if parts[:2] == ("image", "inspect"):
            assert parts[-1] == self.image
            digest = (
                "oci-dev.omnilyzer.ai/omnilyzer/analytics@sha256:" + "f" * 64
                if self.failure == "wrong-repodigest" else self.image
            )
            return CommandResult(0, json.dumps([digest]), "")
        if parts[:2] == ("container", "stop"):
            assert parts[:2] == ("container", "stop")
            assert parts[2] in ("--time", "--timeout")
            assert parts[3:] == ("15", CID)
            if self.failure == "stop-error":
                return CommandResult(1, "", "synthetic stop denial")
            self.running = False
            # Actual Docker29.8.1 puts the deprecated flag warning on stdout.
            # Model that producer response so old callers fail the ID check.
            warning = ("Flag --time has been deprecated, use --timeout instead\n"
                       if parts[2] == "--time" or self.failure == "stop-stdout-warning" else "")
            return CommandResult(0, warning + CID + "\n", "")
        if parts[:2] == ("container", "inspect"):
            assert parts[-1] == CID
            wanted = parts[3]
            metadata = {
                "{{json .Config.Image}}": self.image,
                "{{json .Config.User}}": "10001:10001",
                "{{json .HostConfig.ReadonlyRootfs}}": True,
                "{{json .HostConfig.Privileged}}": False,
                "{{json .HostConfig.CapDrop}}": ["ALL"],
                "{{json .HostConfig.SecurityOpt}}": [
                    "no-new-privileges:true",
                ],
                "{{json .HostConfig.PortBindings}}": (
                    {"3000/tcp": [{"HostIp": "0.0.0.0", "HostPort": "3142"}]}
                    if self.failure == "public-port" else {}
                ),
                "{{json .NetworkSettings.Networks}}": {
                    NETWORK: {
                        "IPAddress": (
                            ("172.20.0.4" if self.slot == "blue" else "172.20.0.3")
                            if self.failure == "shared-IP" else
                            ("172.20.0.3" if self.slot == "blue" else "172.20.0.4")
                        ),
                        "NetworkID": NETWORK_ID,
                        "Gateway": "",
                    },
                },
                "{{json .State.Health.Status}}": (
                    "unhealthy" if self.failure == "unhealthy" else "healthy"
                ),
                "{{json .State.Running}}": self.running,
            }
            assert wanted in metadata
            return CommandResult(0, json.dumps(metadata[wanted]), "")
        prefix = (
            "compose", "--project-name", "omnilyzer-analytics-dev",
            "--file", str(_SUCCESSOR_COMPOSE_OVERLAY.with_name(
                "analytics.compose.review.yaml"
            )),
            "--file", str(_SUCCESSOR_COMPOSE_OVERLAY),
            "--profile", self.slot,
        )
        assert parts[:len(prefix)] == prefix
        command = parts[len(prefix):]
        if command[:1] == ("config",):
            assert command == ("config", "--quiet")
            return CommandResult(0, "", "")
        if command[:1] == ("ps",):
            if "--all" in command and "--format" in command:
                return CommandResult(
                    0,
                    '[{"Name":"unapproved-candidate"}]'
                    if self.failure == "occupied" else "[]",
                    "",
                )
            if "--all" in command and "-q" in command:
                # Simulate the service being replaced by an unrelated container
                # using the same image digest after startup but before rollback.
                selected = (
                    "f" * 64 if self.failure == "replaced-same-image"
                    else CID
                )
                return CommandResult(0, selected if self.created else "", "")
            if "-q" in command:
                return CommandResult(0, CID if self.running else "", "")
            if "--status" in command:
                return CommandResult(
                    0, "[]" if not self.running else '[{"State":"running"}]',
                    "",
                )
            raise AssertionError("unreviewed ps query")
        if command[:1] == ("up",):
            assert command == (
                "up", "--detach", "--no-deps", "--no-recreate",
                "--no-build", "--pull", "never", "analytics-" + self.slot,
            )
            self.created = True
            self.running = True
            if self.failure == "up-error":
                return CommandResult(1, "", "synthetic partial startup")
            return CommandResult(0, "", "")
        if command[:1] == ("exec",):
            assert command[:4] == ("exec", "--no-TTY", "analytics-" + self.slot, "node")
            return CommandResult(
                0, "FAIL" if self.failure == "not-ready" else "READY\n", "",
            )
        if command[:1] == ("stop",):
            assert command == (
                "stop", "--timeout", "15", "analytics-" + self.slot,
            )
            if self.failure == "stop-error":
                return CommandResult(1, "", "synthetic stop denial")
            self.running = False
            return CommandResult(0, "", "")
        raise AssertionError("unreviewed Docker operation")


# Section 2: every positive candidate must possess the real Task014
# canonical schema-3 request, a disposable authentic SSH Ed25519 owner signer,
# and a sealed scope bound to that exact successor request and OCI digest.
class AnalyticsSuccessorCandidateStageTests(unittest.TestCase):
    """First successor startup is not a route switch or public release."""

    def setUp(self):
        """Bind read-only Linux trust fixtures and a nonmutating Docker runner."""
        data, context = AnalyticsSuccessorRequestTests().candidate()
        self.request = parse_analytics_successor_request(
            canonical_bytes(data), **context,
        )
        self.raw = self.request.canonical_bytes()
        self.selected = context["selected"]
        self.runner = SyntheticGreenRunner(self.request.exact_image_reference)
        self.temp = tempfile.TemporaryDirectory(
            prefix="m05-14-green-candidate-",
        )
        self.addCleanup(self.temp.cleanup)
        # Section: future mutating image-pull tests must pass the complete
        # kernel-sealed three-JWT schema-2 FD, not the legacy read-only
        # one-token successor probe. Real JWT signatures are verified by
        # UID991's separate cryptographic admission, not this Docker fake.
        self.fd = make_full_successor_fd(
            self.raw, self.request.exact_image_reference,
        )
        self.addCleanup(os.close, self.fd)
        self.scope = ExitStack()
        self.addCleanup(self.scope.close)
        self.scope.enter_context(signed_owner_fixture(self.selected))
        self.scope.enter_context(
            patch("deployment.analytics_first_install.os.getuid",
                  return_value=991),
        )
        self.scope.enter_context(
            patch("deployment.analytics_first_install.os.geteuid",
                  return_value=991),
        )
        self.scope.enter_context(
            patch("deployment.analytics_first_install.os.getgid",
                  return_value=991),
        )
        self.scope.enter_context(
            patch("deployment.analytics_first_install.os.getegid",
                  return_value=991),
        )
        self.scope.enter_context(
            patch(
                "deployment.analytics_executor_service_config._SUCCESSOR_INSTALLED_ROOT",
                Path(__file__).resolve().parents[2],
            ),
        )
        self.loader = self.scope.enter_context(
            patch("deployment.analytics_executor_service_config.load_analytics_executor_service_config",
                  return_value=(EXPECTED, {
                      "expected_executor_uid": 991,
                      "expected_executor_gid": 991,
                  })),
        )
        for package in (
            "deployment.analytics_first_install",
            "deployment.analytics_private_registry",
        ):
            self.scope.enter_context(
                patch(package + "._require_rootless_socket"),
            )
        self.scope.enter_context(
            patch("deployment.analytics_first_install.review_private_secret_paths",
                  return_value=(
                      "COLLECTOR_DATABASE_URL", "DATABASE_URL",
                      "JWT_REFRESH_SECRET", "JWT_SECRET",
                  )),
        )
        self.scope.enter_context(
            patch("deployment.analytics_first_install._require_mapped_secret_groups"),
        )
        self.scope.enter_context(
            patch("deployment.analytics_private_registry._private_runtime_directory",
                  return_value=Path(self.temp.name)),
        )
        self.scope.enter_context(
            patch("deployment.analytics_private_registry.time.time",
                  return_value=NOW),
        )
        self.scope.enter_context(
            patch("deployment.private_registry_fd.time.time",
                  return_value=NOW),
        )
        self.inspector = self.scope.enter_context(
            patch(
                "deployment.analytics_active_state_review.inspect_analytics_active_state",
                return_value=first_successor_empty_active_state(),
            ),
        )
        self.absent = self.scope.enter_context(
            patch(
                "deployment.analytics_active_state_review.verify_empty_analytics_successor_slot",
                return_value=None,
            ),
        )
        self.registry = AnalyticsPrivateZotPullAdapter(
            self.runner, reviewed_installed_source=EXPECTED,
        )
        self.operation = AnalyticsSuccessorCandidateOperation(
            runner=self.runner, private_registry=self.registry,
            reviewed_installed_source=EXPECTED,
        )

    def stage(self):
        """Call only the future handler's exact transient Zot capability."""
        with scoped_private_zot_request(self.fd, self.raw):
            return self.operation.stage_first_successor_green(self.request)

    def test_signed_green_starts_without_any_route_or_database_mutation(self):
        """Pull immutable OCI, check overlay, hardened runtime and readyz."""
        self.assertEqual(self.stage(), CID)
        self.assertTrue(self.runner.running)
        self.assertGreaterEqual(self.inspector.call_count, 3)
        self.assertGreaterEqual(self.absent.call_count, 2)
        self.assertIn(
            ("sealed-zot-pull", self.request.exact_image_reference),
            self.runner.calls,
        )
        local_checks = [
            entry[-1] for entry in self.runner.calls
            if entry and entry[0] == "compose" and "exec" in entry
        ]
        self.assertEqual(len(local_checks), 2)
        self.assertIn("/readyz", local_checks[0])
        self.assertIn("/livez", local_checks[1])
        self.assertEqual(
            len([a for a in self.runner.calls
                 if a and a[0] == "compose" and "up" in a]), 1,
        )
        self.assertFalse(any(
            "down" in a or "rm" in a or "--force-recreate" in a
            or "analytics-blue" in a or "canary" in a or "ports" in a
            for a in self.runner.calls
        ))
        self.assertFalse(any(
            a and a[0] == "compose" and "stop" in a
            for a in self.runner.calls
        ))
        self.assertEqual(list(Path(self.temp.name).iterdir()), [])

    def test_only_exact_signed_request_can_be_stopped(self):
        """Executor finalization rollback is bound to request and container."""
        self.assertEqual(self.stage(), CID)
        altered = replace(self.request, oidc_jti="unrelated-jti")
        with self.assertRaises(AnalyticsFirstInstallError):
            self.operation.rollback_staged_successor(altered, CID)
        self.assertTrue(self.runner.running)
        with self.assertRaises(AnalyticsFirstInstallError):
            self.operation.rollback_staged_successor(self.request, "f" * 64)
        self.assertTrue(self.runner.running)
        self.assertIsNone(
            self.operation.rollback_staged_successor(self.request, CID),
        )
        self.assertFalse(self.runner.running)

    def test_completed_rollback_stops_exact_id_not_compose_service_name(self):
        """A completed rollback cannot follow a mutable Compose name at stop."""
        self.assertEqual(self.stage(), CID)
        self.assertIsNone(
            self.operation.rollback_staged_successor(self.request, CID),
        )
        self.assertIn(("container", "stop", "--timeout", "15", CID),
                      self.runner.calls)
        self.assertFalse(any(
            a and a[0] == "compose" and "stop" in a
            for a in self.runner.calls
        ))

    def test_completed_rollback_never_filters_extra_stdout_into_a_valid_ack(self):
        """Even successful Docker stop must return only the independently pinned ID."""
        self.assertEqual(self.stage(), CID)
        self.runner.failure = "stop-stdout-warning"
        with self.assertRaises(AnalyticsFirstInstallError):
            self.operation.rollback_staged_successor(self.request, CID)
        self.assertFalse(self.runner.running)  # Stop happened; completion stays HOLD.

    def test_completed_rollback_failed_exact_stop_is_not_reported_success(self):
        """A failed exact-ID stop cannot consume completed rollback authority."""
        self.assertEqual(self.stage(), CID)
        self.runner.failure = "stop-error"
        with self.assertRaises(AnalyticsFirstInstallError):
            self.operation.rollback_staged_successor(self.request, CID)
        self.assertTrue(self.runner.running)
        self.assertFalse(any(
            a and a[0] == "compose" and "stop" in a
            for a in self.runner.calls
        ))

    def test_rollback_rejects_replaced_same_image_container_without_stop(self):
        """A new container ID is not the approved staged release identity."""
        self.assertEqual(self.stage(), CID)
        self.runner.failure = "replaced-same-image"
        with self.assertRaises(AnalyticsFirstInstallError):
            self.operation.rollback_staged_successor(self.request, CID)
        self.assertTrue(self.runner.running)
        self.assertFalse(any(
            a and a[0] == "compose" and "stop" in a
            for a in self.runner.calls
        ))

    def test_untrusted_principal_or_v1_generation_denied_before_docker(self):
        """Incorrect UID/GID and absent root-approved V2 never start anything."""
        with (
            patch("deployment.analytics_first_install.os.geteuid",
                  return_value=1000),
            self.assertRaises(AnalyticsFirstInstallError),
        ):
            self.stage()
        self.assertEqual(self.runner.calls, [])
        with (
            patch(
                "deployment.analytics_executor_service_config.load_analytics_executor_service_config",
                side_effect=PermissionError("no protected V2 source"),
            ),
            self.assertRaises(AnalyticsFirstInstallError),
        ):
            self.stage()
        self.assertEqual(self.runner.calls, [])

    def test_no_scoped_fd_or_other_release_identity_denies_before_pull(self):
        """Caller-created dataclass is insufficient without scoped Zot FD."""
        with self.assertRaises(AnalyticsFirstInstallError):
            self.operation.stage_first_successor_green(self.request)
        self.assertFalse(any(
            a[0] == "sealed-zot-pull" for a in self.runner.calls
        ))
        altered = replace(self.request, exact_image_reference="analytics:latest")
        with (
            scoped_private_zot_request(self.fd, self.raw),
            self.assertRaises(AnalyticsFirstInstallError),
        ):
            self.operation.stage_first_successor_green(altered)
        self.assertFalse(self.runner.created)

    def test_legacy_single_token_fd_cannot_stage_green(self):
        """Historical successor probe token is never an image-pull grant."""
        old = create_sealed_credential(
            TOKEN, expires_at=NOW + 270,
            image=self.request.exact_image_reference,
            canonical_request=self.raw,
            product_id="analytics-successor", now=NOW,
        )
        try:
            with (
                scoped_private_zot_request(old, self.raw),
                self.assertRaises(AnalyticsFirstInstallError),
            ):
                self.operation.stage_first_successor_green(self.request)
            self.assertFalse(self.runner.created)
            self.assertFalse(any(
                "up" in call or "sealed-zot-pull" in call
                for call in self.runner.calls
            ))
        finally:
            os.close(old)

    def test_existing_green_denies_without_pulling_or_overwriting(self):
        """A stopped or unknown candidate is not adopted by --no-recreate."""
        self.runner.failure = "occupied"
        with self.assertRaises(AnalyticsFirstInstallError):
            self.stage()
        self.assertFalse(self.runner.created)
        self.assertFalse(any(
            a[0] == "sealed-zot-pull" for a in self.runner.calls
        ))

    def test_real_owner_signature_is_mandatory_before_first_docker_read(self):
        """Neither a valid dataclass nor a sealed FD substitutes for owner trust."""
        from deployment import analytics_executor as executor
        with (
            patch.object(
                executor, "_OWNER_APPROVAL_FILE",
                Path(self.temp.name) / "missing-owner-approval.json",
            ),
            self.assertRaises(AnalyticsFirstInstallError),
        ):
            self.stage()
        self.assertEqual(self.runner.calls, [])

    def test_expired_global_budget_stops_partial_green_with_cleanup_reserve(self):
        """After up, 570s stage timeout still leaves independent stop budget."""
        object.__setattr__(
            self.operation, "_clock",
            lambda: 600.0 if self.runner.created else 0.0,
        )
        with self.assertRaises(AnalyticsFirstInstallError):
            self.stage()
        self.assertTrue(self.runner.created)
        self.assertFalse(self.runner.running)
        self.assertEqual(
            len([a for a in self.runner.calls
                 if a and a[0] == "compose" and "stop" in a]), 1,
        )
        self.assertEqual(list(Path(self.temp.name).iterdir()), [])

    def test_invalid_rollback_id_type_is_denied_without_docker(self):
        """Type confusion cannot emit raw TypeError or stop another service."""
        self.assertEqual(self.stage(), CID)
        before = len(self.runner.calls)
        for invalid in (None, 1, True, {}, [], "invalid"):
            with self.subTest(value=invalid):
                with self.assertRaises(AnalyticsFirstInstallError):
                    self.operation.rollback_staged_successor(self.request, invalid)
                self.assertTrue(self.runner.running)
        self.assertEqual(len(self.runner.calls), before)

    def test_network_must_be_same_internal_bridge_and_distinct_private_ip(self):
        """No public replacement network or wrong Docker bridge may host green."""
        for failure in ("wrong-network", "public-network", "shared-IP"):
            with self.subTest(failure=failure):
                self.runner = SyntheticGreenRunner(
                    self.request.exact_image_reference, failure=failure,
                )
                self.registry = AnalyticsPrivateZotPullAdapter(
                    self.runner, reviewed_installed_source=EXPECTED,
                )
                self.operation = AnalyticsSuccessorCandidateOperation(
                    runner=self.runner, private_registry=self.registry,
                    reviewed_installed_source=EXPECTED,
                )
                with self.assertRaises(AnalyticsFirstInstallError):
                    self.stage()
                if failure != "shared-IP":
                    self.assertFalse(self.runner.created)
                else:
                    self.assertTrue(self.runner.created)
                    self.assertFalse(self.runner.running)

    def test_mismatched_installed_source_root_rejected_before_docker(self):
        """Even a valid signed config cannot authorize using dev worktree YAML."""
        from deployment import analytics_executor_service_config as config
        with (
            patch.object(config, "_SUCCESSOR_INSTALLED_ROOT",
                         Path("/opt/unreviewed-deployment")),
            self.assertRaises(AnalyticsFirstInstallError),
        ):
            self.stage()
        self.assertEqual(self.runner.calls, [])

    def test_wrong_local_digest_rejected_before_candidate_start(self):
        """A mismatched local RepoDigest does not become runtime authority."""
        self.runner.failure = "wrong-repodigest"
        with self.assertRaises(AnalyticsFirstInstallError):
            self.stage()
        self.assertFalse(self.runner.created)
        self.assertFalse(self.runner.running)

    def test_partial_up_and_public_bind_and_unhealthy_are_stopped(self):
        """Every untrusted candidate failure is stop-only, never Compose down."""
        for failure in ("up-error", "public-port", "unhealthy", "not-ready"):
            with self.subTest(failure=failure):
                self.runner = SyntheticGreenRunner(
                    self.request.exact_image_reference, failure=failure,
                )
                self.registry = AnalyticsPrivateZotPullAdapter(
                    self.runner, reviewed_installed_source=EXPECTED,
                )
                self.operation = AnalyticsSuccessorCandidateOperation(
                    runner=self.runner, private_registry=self.registry,
                    reviewed_installed_source=EXPECTED,
                )
                with self.assertRaises(AnalyticsFirstInstallError):
                    self.stage()
                self.assertTrue(self.runner.created)
                self.assertFalse(self.runner.running)
                self.assertEqual(
                    len([a for a in self.runner.calls
                         if a and a[0] == "compose" and "stop" in a]),
                    1,
                )
                self.assertFalse(any(
                    "down" in a or "rm" in a or "analytics-blue" in a
                    for a in self.runner.calls
                ))


# Section 4: pin the exact image-to-slot relationship for ordinary
# upgrades without granting deployment to this shape-only helper.
class OrdinarySuccessorComposeImagesTests(unittest.TestCase):
    """One immutable previous image and distinct next image in either slot."""

    def test_green_and_blue_candidate_images_are_never_swapped(self):
        """Both approved Compose profiles use the same isolated image inputs."""
        previous = "oci-dev.omnilyzer.ai/omnilyzer/analytics@sha256:" + "a" * 64
        next_image = "oci-dev.omnilyzer.ai/omnilyzer/analytics@sha256:" + "b" * 64
        for slot in ("blue", "green"):
            with self.subTest(slot=slot):
                env, service = _review_successor_compose_images(
                    previous_image=previous, candidate_image=next_image,
                    candidate_slot=slot,
                )
                self.assertEqual(service, "analytics-" + slot)
                self.assertEqual(set(env), {
                    "PATH", "LANG", "ANALYTICS_BLUE_IMAGE", "ANALYTICS_GREEN_IMAGE",
                })
                self.assertEqual(env["ANALYTICS_BLUE_IMAGE"],
                                 next_image if slot == "blue" else previous)
                self.assertEqual(env["ANALYTICS_GREEN_IMAGE"],
                                 next_image if slot == "green" else previous)
                self.assertNotIn("TOKEN", str(env))

    def test_existing_compose_selector_supports_both_private_profiles(self):
        """No new Compose definition, network or public listener is needed."""
        from deployment.analytics_signed_release_consumer import PINNED_IMAGE
        operation = object.__new__(AnalyticsSuccessorCandidateOperation)
        candidate = "oci-dev.omnilyzer.ai/omnilyzer/analytics@sha256:" + "b" * 64
        for slot in ("green", "blue"):
            with self.subTest(slot=slot), patch.object(
                AnalyticsSuccessorCandidateOperation, "_docker",
                return_value=CommandResult(0, "", ""),
            ) as docker:
                operation._compose(
                    candidate, "config", "--quiet",
                    previous_image=PINNED_IMAGE, candidate_slot=slot,
                )
                args, kwargs = docker.call_args
                self.assertIn("--profile", args)
                self.assertEqual(args[args.index("--profile") + 1], slot)
                self.assertEqual(kwargs, {
                    "previous_image": PINNED_IMAGE, "candidate_slot": slot,
                })
                self.assertIn(str(_SUCCESSOR_COMPOSE_OVERLAY), args)

    def test_exact_id_cleanup_is_slot_scoped_without_retargeting(self):
        """Rollback may stop only the verified candidate ID in either slot."""
        operation = object.__new__(AnalyticsSuccessorCandidateOperation)
        previous = "oci-dev.omnilyzer.ai/omnilyzer/analytics@sha256:" + "a" * 64
        candidate = "oci-dev.omnilyzer.ai/omnilyzer/analytics@sha256:" + "b" * 64
        target_id = "c" * 64
        for slot in ("blue", "green"):
            with self.subTest(slot=slot), patch.object(
                AnalyticsSuccessorCandidateOperation, "_compose",
                return_value=CommandResult(0, target_id, ""),
            ) as compose, patch.object(
                AnalyticsSuccessorCandidateOperation, "_docker",
                side_effect=[
                    CommandResult(0, '"' + candidate + '"', ""),
                    CommandResult(0, target_id, ""),
                    CommandResult(0, "false", ""),
                ],
            ) as docker:
                self.assertTrue(operation._stop_candidate_if_owned(
                    candidate, expected_id=target_id,
                    previous_image=previous, candidate_slot=slot,
                ))
                compose.assert_called_once_with(
                    candidate, "ps", "--all", "-q", "analytics-" + slot,
                    previous_image=previous, candidate_slot=slot,
                )
                self.assertEqual(docker.call_count, 3)
                self.assertEqual(docker.call_args_list[1].args[1:4],
                                 ("container", "stop", "--timeout"))
                self.assertEqual(docker.call_args_list[1].args[-1], target_id)
                self.assertTrue(all(
                    item.kwargs == {"previous_image": previous, "candidate_slot": slot}
                    for item in docker.call_args_list
                ))

    def test_replaced_candidate_never_reaches_docker_stop(self):
        """A changed Compose container ID cannot be mistaken for owned."""
        operation = object.__new__(AnalyticsSuccessorCandidateOperation)
        previous = "oci-dev.omnilyzer.ai/omnilyzer/analytics@sha256:" + "a" * 64
        candidate = "oci-dev.omnilyzer.ai/omnilyzer/analytics@sha256:" + "b" * 64
        for slot in ("blue", "green"):
            with self.subTest(slot=slot), patch.object(
                AnalyticsSuccessorCandidateOperation, "_compose",
                return_value=CommandResult(0, "d" * 64, ""),
            ), patch.object(
                AnalyticsSuccessorCandidateOperation, "_docker",
            ) as docker:
                self.assertFalse(operation._stop_candidate_if_owned(
                    candidate, expected_id="c" * 64,
                    previous_image=previous, candidate_slot=slot,
                ))
                docker.assert_not_called()

    def test_mutable_or_ambiguous_successor_images_are_rejected(self):
        """No mutable tag, foreign registry, zero digest or unreviewed slot."""
        previous = "oci-dev.omnilyzer.ai/omnilyzer/analytics@sha256:" + "a" * 64
        next_image = "oci-dev.omnilyzer.ai/omnilyzer/analytics@sha256:" + "b" * 64
        cases = (
            (previous, previous, "green"),
            (previous, next_image, "blue/../green"),
            (previous, next_image, None),
            (previous, next_image, True),
            (previous, "omnilyzer/analytics:latest", "green"),
            (previous, "oci-dev.omnilyzer.ai/other/analytics@sha256:" + "b" * 64, "green"),
            (previous, "oci-dev.omnilyzer.ai/omnilyzer/analytics@sha256:" + "0" * 64, "green"),
            ("oci-dev.omnilyzer.ai/omnilyzer/analytics@sha256:" + "A" * 64, next_image, "green"),
            (None, next_image, "green"),
        )
        for former, candidate, slot in cases:
            with self.subTest(previous=former, candidate=candidate, slot=slot):
                with self.assertRaises(AnalyticsFirstInstallError):
                    _review_successor_compose_images(
                        previous_image=former, candidate_image=candidate,
                        candidate_slot=slot,
                    )


# Section 4b: the original private signed staging works for a blue
# candidate after active green and an fsynced verified historical retirement.
class OrdinaryBlueCandidateStageTests(unittest.TestCase):
    """Reuse the first-successor implementation for the second opposite slot."""

    def setUp(self):
        """Keep all protected UID991/signature/rootless fixtures unchanged."""
        import hashlib
        from dataclasses import replace
        from deployment.analytics_route_journal import AnalyticsRouteJournal
        AnalyticsSuccessorCandidateStageTests.setUp(self)
        # Model the REAL generation4 layout, preserving a DISTINCT legacy
        # candidate path. The previous fixture patched that old constant to
        # the source tree and masked the native SHA-root mismatch.
        self.ordinary_root = Path(self.temp.name) / (
            "analytics-app-release-" + EXPECTED["reviewed_installed_commit"]
        )
        runtime = self.ordinary_root / "deployment/runtime/dev"
        runtime.mkdir(parents=True)
        for name in ("analytics.compose.review.yaml", "analytics.compose.successor-ports.yaml"):
            (runtime / name).write_bytes((_SUCCESSOR_COMPOSE_OVERLAY.parent / name).read_bytes())
        overlay = runtime / "analytics.compose.successor-ports.yaml"
        self.scope.enter_context(patch(
            "deployment.analytics_executor_service_config._SUCCESSOR_INSTALLED_ROOT",
            Path(self.temp.name) / "analytics-app-candidate"))
        self.scope.enter_context(patch("deployment.analytics_first_install.COMPOSE_FILE",
                                      runtime / "analytics.compose.review.yaml"))
        self.scope.enter_context(patch("deployment.analytics_first_install._SUCCESSOR_COMPOSE_OVERLAY", overlay))
        self.scope.enter_context(patch(__name__ + "._SUCCESSOR_COMPOSE_OVERLAY", overlay))
        self.loader.return_value[1]["owner_authorized_ordinary_successor"] = True
        data, context = AnalyticsSuccessorRequestTests().candidate()
        prior_digest = "sha256:" + "a" * 64
        prior_image = "oci-dev.omnilyzer.ai/omnilyzer/analytics@" + prior_digest
        data["ingress_reference"] = {
            **data["ingress_reference"], "slot": "blue", "active_slot": "green",
        }
        data["rollback_reference"] = {
            **data["rollback_reference"], "previous_digest": prior_digest,
            "previous_slot": "green",
        }
        signed, selected, owner, identity = (
            context["signed_release"], context["selected"],
            context["owner_approval"], context["identity"],
        )
        intent = canonical_bytes({
            "product_id": "analytics", "release_version": selected.release_version,
            "source_sha": selected.platform_workflow_commit, "image": signed.image,
            "run_id": identity.run_id, "run_attempt": identity.run_attempt,
            "release_manifest_sha256": signed.manifest_sha256,
            "provenance_sha256": signed.provenance_sha256,
            "source_claim_sha256": signed.source.claim_sha256,
            "owner_approval_sha256": owner.approval_sha256,
            "previous_digest": prior_digest,
        })
        data["promotion_request_sha256"] = hashlib.sha256(intent).hexdigest()
        context["observed_active_digest"] = prior_digest
        context["observed_active_slot"] = "green"
        self.request = parse_analytics_successor_request(canonical_bytes(data), **context)
        self.raw = self.request.canonical_bytes()
        self.fd = make_full_successor_fd(self.raw, signed.image)
        self.addCleanup(os.close, self.fd)
        self.runner = SyntheticGreenRunner(signed.image, slot="blue", previous_image=prior_image)
        self.registry = AnalyticsPrivateZotPullAdapter(
            self.runner, reviewed_installed_source=EXPECTED,
        )
        self.operation = AnalyticsSuccessorCandidateOperation(
            runner=self.runner, private_registry=self.registry,
            reviewed_installed_source=EXPECTED,
        )
        self.inspector.return_value = replace(
            first_successor_empty_active_state(), active_slot="green",
            active_image=prior_image, active_digest=prior_digest,
            active_container_id="e" * 64,
            active_child_ip="172.20.0.4", candidate_slot="blue",
        )
        self.journal = object.__new__(AnalyticsRouteJournal)
        self.retired = dict(
            phase="slot_empty", request_sha256=hashlib.sha256(self.raw).hexdigest(),
            prior_generation=1, active_slot="green", active_image=prior_image,
            active_container_id="e" * 64, dormant_slot="blue",
            dormant_image="oci-dev.omnilyzer.ai/omnilyzer/analytics@sha256:" + "d" * 64,
            dormant_container_id="d" * 64, next_image=signed.image,
        )
        self.scope.enter_context(patch.object(
            AnalyticsRouteJournal, "exclusive_active", return_value=True,
        ))
        self.retirement = self.scope.enter_context(patch.object(
            AnalyticsRouteJournal, "read_slot_retirement", return_value=self.retired,
        ))
        self.empty_blue = self.scope.enter_context(patch(
            "deployment.analytics_active_state_review.verify_empty_analytics_candidate_slot",
            return_value=None,
        ))

    def stage(self):
        """Stage the ordinary blue under the exact original sealed Zot FD."""
        with scoped_private_zot_request(self.fd, self.raw):
            return self.operation.stage_ordinary_successor(
                self.request, journal=self.journal,
            )

    def test_active_green_stages_private_healthy_blue_and_rollback_is_exact(self):
        """Only the candidate is started and it can be stopped by exact ID."""
        identifier = self.stage()
        self.assertEqual(identifier, CID)
        self.assertTrue(self.runner.running)
        self.assertGreaterEqual(self.inspector.call_count, 3)
        self.assertEqual(self.empty_blue.call_count, 4)
        self.assertEqual(self.retirement.call_count, 2)
        self.assertTrue(any(
            call and call[0] == "compose" and "--profile" in call
            and "blue" in call for call in self.runner.calls
        ))
        self.operation.rollback_staged_successor(self.request, identifier)
        self.assertFalse(self.runner.running)
        self.assertIn(("container", "stop", "--timeout", "15", CID), self.runner.calls)
        self.assertFalse(any(
            "--volumes" in call or "down" in call or "prune" in call
            for call in self.runner.calls
        ))

    def test_ordinary_uses_sha_named_root_with_distinct_legacy_candidate(self):
        from deployment.analytics_executor_service_config import (
            _SUCCESSOR_INSTALLED_ROOT, ordinary_analytics_source_root,
        )
        self.assertNotEqual(self.ordinary_root, _SUCCESSOR_INSTALLED_ROOT)
        self.assertEqual(Path(ordinary_analytics_source_root(EXPECTED['reviewed_installed_commit'])),
                         self.ordinary_root)
        self.assertEqual(self.stage(), CID)
        self.assertTrue(any(str(self.ordinary_root) in ' '.join(call) for call in self.runner.calls))

    def test_ordinary_rejects_missing_or_conflicting_generation_authority_before_docker(self):
        identity=self.loader.return_value[1]
        for change in ({'owner_authorized_ordinary_successor':False},
                       {'owner_authorized_first_successor':True}):
            with self.subTest(change=change),patch.dict(identity,change),self.assertRaises(AnalyticsFirstInstallError):
                self.stage()
            self.assertEqual(self.runner.calls,[])

    def test_ordinary_rejects_legacy_or_foreign_compose_path_before_docker(self):
        from deployment import analytics_executor_service_config as config
        for root in (config._SUCCESSOR_INSTALLED_ROOT,
                     self.ordinary_root.with_name('analytics-app-release-'+'e'*40)):
            diagnostic=StringIO()
            with self.subTest(root=root),patch('sys.stderr',diagnostic),patch(
                'deployment.analytics_first_install.COMPOSE_FILE',
                root/'deployment/runtime/dev/analytics.compose.review.yaml'
            ),self.assertRaises(AnalyticsFirstInstallError):self.stage()
            self.assertEqual(self.runner.calls,[])
            self.assertEqual(diagnostic.getvalue(),'TASK014_ANALYTICS_SUCCESSOR_CANDIDATE_HOLD phase=source_paths\n')

    def test_registry_refuses_occupied_blue_before_pull(self):
        """An existing stopped or rerouted blue cannot be overwritten."""
        from deployment.analytics_active_state_review import AnalyticsActiveStateDenied
        self.empty_blue.side_effect = AnalyticsActiveStateDenied("occupied blue")
        with self.assertRaises(AnalyticsFirstInstallError):
            self.stage()
        self.assertFalse(self.runner.created)
        self.assertEqual(self.runner.calls, [])

    def test_unlocked_journal_cannot_start_or_pull_blue(self):
        """A real UID991 operation lock is required for ordinary successor."""
        from deployment.analytics_route_journal import AnalyticsRouteJournal
        with patch.object(AnalyticsRouteJournal, "exclusive_active", return_value=False):
            with self.assertRaises(AnalyticsFirstInstallError):
                self.stage()
        self.assertFalse(self.runner.created)
        self.assertEqual(self.runner.calls, [])

    def test_mismatched_retirement_proof_cannot_start_candidate(self):
        """No image pull when the durable request/source identity differs."""
        self.retirement.return_value = {**self.retired, "next_image": (
            "oci-dev.omnilyzer.ai/omnilyzer/analytics@sha256:" + "f" * 64
        )}
        with self.assertRaises(AnalyticsFirstInstallError):
            self.stage()
        self.assertFalse(self.runner.created)
        self.assertEqual(self.runner.calls, [])

# Section 5: exact dormant rollback retirement, ONLY under existing UID991
# journal lock and independently reviewed canonical candidate request.
class DormantRollbackRetirementOperationTests(unittest.TestCase):
    """No active writer, volume, OCI image or database can be deleted."""

    def setUp(self):
        """Make an ordinary green->blue request and original journal identity."""
        from deployment.analytics_route_journal import AnalyticsRouteJournal
        from deployment.analytics_active_state_review import AnalyticsActiveState
        import hashlib
        data, context = AnalyticsSuccessorRequestTests().candidate()
        active = "sha256:" + "a" * 64
        PREFIX = "oci-dev.omnilyzer.ai/omnilyzer/analytics@"
        data["ingress_reference"] = {
            **data["ingress_reference"], "slot": "blue", "active_slot": "green",
        }
        data["rollback_reference"] = {
            **data["rollback_reference"], "previous_digest": active,
            "previous_slot": "green",
        }
        context["observed_active_digest"] = active
        context["observed_active_slot"] = "green"
        selected, signed, owner, identity = (
            context["selected"], context["signed_release"],
            context["owner_approval"], context["identity"],
        )
        intent = canonical_bytes({
            "product_id": "analytics", "release_version": selected.release_version,
            "source_sha": selected.platform_workflow_commit, "image": signed.image,
            "run_id": identity.run_id, "run_attempt": identity.run_attempt,
            "release_manifest_sha256": signed.manifest_sha256,
            "provenance_sha256": signed.provenance_sha256,
            "source_claim_sha256": signed.source.claim_sha256,
            "owner_approval_sha256": owner.approval_sha256,
            "previous_digest": active,
        })
        data["promotion_request_sha256"] = hashlib.sha256(intent).hexdigest()
        self.request = parse_analytics_successor_request(canonical_bytes(data), **context)
        self.pending = {
            "phase": "retirement_pending",
            "request_sha256": hashlib.sha256(self.request.canonical_bytes()).hexdigest(),
            "active_slot": "green", "active_image": PREFIX + active,
            "active_container_id": "e" * 64,
            "dormant_slot": "blue", "dormant_image": PREFIX + "sha256:" + "d" * 64,
            "dormant_container_id": "d" * 64,
            "next_image": signed.image,
        }
        self.live = AnalyticsActiveState(
            schema_version=1, active_slot="green", active_digest=active,
            active_image=PREFIX + active, active_container_id="e" * 64,
            active_child_ip="172.20.0.4", active_network_id="f" * 64,
            private_ingress_port=3141, candidate_slot="blue", candidate_port=3142,
        )
        self.journal = object.__new__(AnalyticsRouteJournal)
        self.operation = object.__new__(AnalyticsSuccessorCandidateOperation)

    def run_retirement(self, *, changes=None, replacement=None, stop_result=None,
                       occupied=False, uid=991, locked=True, running=False,
                       stop_ack=None, inspect_result=None):
        """Model signed predecessor, durable intent and each scoped Docker command."""
        from deployment.analytics_route_journal import AnalyticsRouteJournal
        from unittest.mock import patch
        pending = self.pending if changes is None else {**self.pending, **changes}
        snapshot = self.live if replacement is None else replacement
        responses = [CommandResult(0,
            ("true" if running else "false") if inspect_result is None else inspect_result,
            "")]
        if running:
            responses.append(CommandResult(0,
                self.pending["dormant_container_id"] if stop_ack is None else stop_ack,
                ""))
        responses.append(CommandResult(0,
            self.pending["dormant_container_id"] if stop_result is None else stop_result,
            ""))
        with patch("deployment.analytics_first_install.os.getuid", return_value=uid), patch(
            "deployment.analytics_first_install.os.geteuid", return_value=uid,
        ), patch("deployment.analytics_first_install.os.getgid", return_value=uid), patch(
            "deployment.analytics_first_install.os.getegid", return_value=uid,
        ), patch.object(AnalyticsRouteJournal, "exclusive_active", return_value=locked), patch.object(
            AnalyticsRouteJournal, "read_slot_retirement", return_value=pending,
        ), patch.object(
            AnalyticsRouteJournal, "confirm_slot_retired",
        ) as confirmed, patch(
            "deployment.analytics_active_state_review.inspect_analytics_active_state",
            return_value=snapshot,
        ) as live, patch(
            "deployment.analytics_active_state_review.inspect_dormant_analytics_candidate",
            side_effect=ValueError("occupied") if occupied else None,
        ) as dormant, patch.object(
            AnalyticsSuccessorCandidateOperation, "_docker", side_effect=responses,
        ) as docker:
            self.operation.retire_dormant_rollback_container(
                request=self.request, journal=self.journal,
            )
            return docker, confirmed, live, dormant

    def test_exact_stopped_id_only_no_data_or_image_mutation(self):
        """A verified stopped blue is removed only by ID, without volumes."""
        from unittest.mock import call
        docker, confirmed, live, dormant = self.run_retirement()
        image = self.request.exact_image_reference
        suffix = dict(previous_image=self.pending["active_image"], candidate_slot="blue")
        self.assertEqual(docker.call_args_list, [
            call(image, "container", "inspect", "--format",
                 "{{json .State.Running}}", "d" * 64, **suffix),
            call(image, "container", "rm", "d" * 64, **suffix),
        ])
        confirmed.assert_called_once_with(pending=self.pending)
        self.assertEqual(dormant.call_count, 2)
        self.assertEqual(live.call_count, 3)
        self.assertFalse(any(
            word in repr(docker.call_args_list) for word in (
                "--volumes", "--force", "down", "image rm", "prune", "compose",
            )
        ))

    def test_running_signed_standby_is_stopped_by_exact_id_before_removal(self):
        """Never stop active green; blue stop occurs only after journal custody."""
        from unittest.mock import call
        docker, confirmed, live, dormant = self.run_retirement(running=True)
        image = self.request.exact_image_reference
        suffix = dict(previous_image=self.pending["active_image"], candidate_slot="blue")
        self.assertEqual(docker.call_args_list, [
            call(image, "container", "inspect", "--format",
                 "{{json .State.Running}}", "d" * 64, **suffix),
            call(image, "container", "stop", "--timeout", "15", "d" * 64, **suffix),
            call(image, "container", "rm", "d" * 64, **suffix),
        ])
        self.assertEqual(dormant.call_count, 2)
        self.assertIs(dormant.call_args_list[0].kwargs["allow_running_standby"], True)
        self.assertNotIn("allow_running_standby", dormant.call_args_list[1].kwargs)
        self.assertEqual(live.call_count, 3)
        confirmed.assert_called_once_with(pending=self.pending)

    def test_wrong_stop_id_and_unknown_runtime_leave_retirement_hold(self):
        """A malformed inspection or wrong stop acknowledgement must deny."""
        for case in (
            {"running": True, "stop_ack": "c" * 64},
            {"inspect_result": "unknown"},
        ):
            with self.subTest(case=case), self.assertRaises(AnalyticsFirstInstallError):
                self.run_retirement(**case)

    def test_wrong_uid_journal_lock_old_id_and_route_never_remove(self):
        """Do not remove anything unless every trusted boundary matches."""
        from dataclasses import replace
        for variant in (
            {"uid": 1005}, {"locked": False},
            {"changes": {"active_container_id": "c" * 64}},
            {"changes": {"request_sha256": "f" * 64}},
            {"replacement": replace(self.live, active_slot="blue")},
            {"occupied": True},
            {"stop_result": "c" * 64},
        ):
            with self.subTest(variant=variant), self.assertRaises(AnalyticsFirstInstallError):
                self.run_retirement(**variant)


if __name__ == "__main__":
    unittest.main()
