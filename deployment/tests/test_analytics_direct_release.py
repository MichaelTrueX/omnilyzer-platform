"""File: deployment/tests/test_analytics_direct_release.py

Purpose: Exercise two ordinary releases, functional failure, rollback and
    replay through the fixed Compose adapter and the durable release journal.
Related: deployment/analytics_direct_{release,compose}.py.
The Docker transport and verified admission are local fixtures.
"""
from dataclasses import replace
import errno
import fcntl
import hashlib
import json
import os
import subprocess
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import patch

from deployment.analytics_direct_admission import (
    APPROVAL_NAMESPACE, DEV_APPROVAL_NAMESPACE, DEV_NAMESPACE, DEV_POLICY, OWNER, DEV,
    SignedAnalyticsAdmission,
)
from deployment.analytics_direct_compose import (
    AnalyticsProdCompose, DOCKER, IMAGE_PREFIX, PROJECT, SERVICE,
)
from deployment.analytics_direct_release import (
    DevAcceptance, DirectReleaseHold, ReleaseApproval, release_analytics,
)
from deployment.analytics_signed_release_consumer import AnalyticsSignedEvidenceReview
from deployment.analytics_signed_source_pin import AnalyticsSourceReviewReceipt
from deployment.docker_runtime import CommandResult


def digest(character: str) -> str:
    """Produce an isolated test digest."""
    return "sha256:" + character * 64


class FixtureAdmission:
    """Supply fixture evidence through the trusted local adapter interface."""

    def __init__(self, candidate, previous, number):
        """Bind a distinct approval and DEV receipt to one exact candidate."""
        self.claim = ReleaseApproval(
            str(number) * 64, "prod", str(number) * 40, candidate, previous,
            "a" * 64, int(time.time()) + 60,
        )
        source = AnalyticsSourceReviewReceipt(
            self.claim.source_commit, "b" * 40, candidate,
            "c" * 64, "d" * 64, "e" * 64,
        )
        self.evidence = AnalyticsSignedEvidenceReview(
            f"1.0.{number}", IMAGE_PREFIX + candidate, number, "f" * 64, "a" * 64, source,
        )
        self.accepted = DevAcceptance(self.claim.source_commit, candidate, "a" * 64)

    def verify(self, approval_id):
        """Return exact fixture evidence, never actual credentials."""
        if approval_id != self.claim.approval_id:
            raise AssertionError("unexpected approval ID")
        return self.evidence, self.claim, self.accepted


class FixtureDocker:
    """Exercise exact Docker argv and emulate one disposable Analytics service."""

    def __init__(self):
        """Retain a previous healthy digest and record all changes."""
        self.image = IMAGE_PREFIX + digest("a")
        self.switches = []
        self.fail_after_switch = False
        self.exit_digest = None
        self.container = "f" * 64

    def run(self, argv, *, cwd, environment, timeout):
        """Model Docker metadata and the single supported Compose operation."""
        if argv[:len(DOCKER)] != DOCKER:
            raise AssertionError("wrong Docker endpoint")
        command = argv[len(DOCKER):]
        if command[:2] == ("image", "inspect"):
            return CommandResult(0, digest("d") + " " + json.dumps([command[-1]]), "")
        if command[0] == "ps":
            assert "--all" in command
            assert f"label=com.docker.compose.project={PROJECT}" in command
            assert f"label=com.docker.compose.service={SERVICE}" in command
            return CommandResult(0, self.container, "")
        if command[:2] == ("container", "inspect"):
            assert command[-1] == self.container
            status = "exited" if self.image == IMAGE_PREFIX + str(self.exit_digest) else "running"
            return CommandResult(0, self.image + " " + digest("d") + " " + status, "")
        if command[0] == "compose":
            assert command[-7:] == ("up", "--detach", "--no-deps", "--no-build", "--pull", "never", SERVICE)
            self.image = environment["ANALYTICS_PROD_IMAGE"]
            self.switches.append(self.image.removeprefix(IMAGE_PREFIX))
            if self.fail_after_switch:
                raise OSError(errno.ETIMEDOUT, "fixture timeout after switch")
            return CommandResult(0, "", "")
        raise AssertionError("unexpected Docker command")


class AnalyticsDirectReleaseTest(unittest.TestCase):
    """Test the direct transaction without contacting any deployment host."""

    def setUp(self):
        """Create private temporary state and a real adapter with fake Docker."""
        root = tempfile.TemporaryDirectory()
        self.addCleanup(root.cleanup)
        boundary = patch("deployment.analytics_direct_compose._require_prod_runtime")
        boundary.start()
        self.addCleanup(boundary.stop)
        self.state = Path(root.name)
        self.docker = FixtureDocker()
        self.unhealthy = None
        self.runtime = AnalyticsProdCompose(self.functional_probe)
        self.runtime._runner = self.docker

    def functional_probe(self, container):
        """Mark only the selected fixture image unhealthy."""
        assert container == self.docker.container
        return self.docker.image not in {
            IMAGE_PREFIX + str(self.unhealthy), IMAGE_PREFIX + str(self.docker.exit_digest),
        }

    def release(self, fixture, *, enabled=True):
        """Call the same entry point with explicit sandbox activation."""
        return release_analytics(
            "prod", fixture.claim.approval_id, state=self.state,
            admission=fixture, runtime=self.runtime, deployment_enabled=enabled,
        )

    def test_two_successive_releases_and_replay(self):
        """Use the same operator for two different versions without redoing an old release."""
        first = FixtureAdmission(digest("b"), digest("a"), 1)
        second = FixtureAdmission(digest("c"), digest("b"), 2)
        self.assertEqual(self.release(first).verified_digest, digest("b"))
        self.assertEqual(self.release(second).verified_digest, digest("c"))
        replay = self.release(first)
        self.assertTrue(replay.replayed)
        self.assertEqual(replay.verified_digest, digest("b"))
        self.assertEqual(self.docker.switches, [digest("b"), digest("c")])
        self.assertEqual(self.runtime.observed_digest(), digest("c"))

    def test_failed_user_journey_restores_previous_digest_once(self):
        """Do one verified rollback and consume the failed target approval."""
        fixture = FixtureAdmission(digest("b"), digest("a"), 1)
        self.unhealthy = digest("b")
        result = self.release(fixture)
        self.assertEqual((result.outcome, result.verified_digest), ("rolled_back", digest("a")))
        self.assertTrue(self.release(fixture).replayed)
        self.assertEqual(self.docker.switches, [digest("b"), digest("a")])

    def test_ambiguous_activation_preserves_journal_and_blocks_next_attempt(self):
        """A timeout after the daemon changed state cannot replay or chain another deployment."""
        self.docker.fail_after_switch = True
        failed = FixtureAdmission(digest("b"), digest("a"), 1)
        other = FixtureAdmission(digest("c"), digest("b"), 2)
        with self.assertRaises(TimeoutError):
            self.release(failed)
        self.docker.fail_after_switch = False
        for fixture in (failed, other):
            with self.assertRaisesRegex(DirectReleaseHold, "requires reconciliation"):
                self.release(fixture)
        self.assertEqual(self.docker.switches, [digest("b")])

    def test_wrong_receipt_wrong_base_expired_and_disabled_are_inert(self):
        """Reject malformed admission or stale authority before touching Docker."""
        fixture = FixtureAdmission(digest("b"), digest("a"), 1)
        with self.assertRaisesRegex(DirectReleaseHold, "disabled"):
            self.release(fixture, enabled=False)
        fixture.accepted = replace(fixture.accepted, digest=digest("c"))
        with self.assertRaisesRegex(DirectReleaseHold, "verified DEV acceptance"):
            self.release(fixture)
        fixture.accepted = replace(fixture.accepted, digest=digest("b"))
        fixture.claim = replace(fixture.claim, previous_digest=digest("c"))
        with self.assertRaisesRegex(DirectReleaseHold, "rollback version"):
            self.release(fixture)
        fixture.claim = replace(fixture.claim, previous_digest=digest("a"), expires_at=1)
        with self.assertRaisesRegex(DirectReleaseHold, "approval expired"):
            self.release(fixture)
        self.assertEqual(self.docker.switches, [])

    def test_operator_lock_serializes_runs(self):
        """Reject concurrent deployment before admission or runtime changes."""
        descriptor = os.open(self.state, os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, descriptor)
        fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        fixture = FixtureAdmission(digest("b"), digest("a"), 1)
        with self.assertRaisesRegex(DirectReleaseHold, "local lock"):
            self.release(fixture)
        self.assertEqual(self.docker.switches, [])


    def test_real_signatures_bind_prod_to_task013_and_dev_receipt(self):
        """Reject altered target and DEV evidence using actual disposable SSH signatures."""
        fake = FixtureAdmission(digest("b"), digest("a"), 1)
        prior = replace(
            fake.evidence, image=IMAGE_PREFIX + digest("a"), manifest_sha256="a" * 64,
            source=replace(fake.evidence.source, oci_manifest_digest=digest("a")),
        )
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        directory = Path(temporary.name)

        def sign(name, identity, namespace, record):
            """Sign a canonical fixture using an ephemeral authority for this test."""
            key = directory / name
            data = directory / (name + ".json")
            raw = (json.dumps(record, sort_keys=True, separators=(",", ":")) + "\n").encode()
            data.write_bytes(raw)
            subprocess.run(
                ("/usr/bin/ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key)),
                check=True, capture_output=True,
            )
            subprocess.run(
                ("/usr/bin/ssh-keygen", "-Y", "sign", "-f", str(key), "-n", namespace, str(data)),
                check=True, capture_output=True,
            )
            public = key.with_suffix(".pub").read_bytes()
            signers = f'{identity} namespaces="{namespace}" '.encode() + public
            return raw, data.with_suffix(".json.sig").read_bytes(), signers

        dev, dev_signature, dev_signers = sign("dev", DEV, DEV_NAMESPACE, {
            "kind": "analytics-dev-functional-acceptance-v1",
            "source_commit": fake.claim.source_commit, "digest": fake.claim.candidate_digest,
        })
        request, request_signature, owner_signers = sign("owner", OWNER, APPROVAL_NAMESPACE, {
            "scope": "analytics-application-only-rollback-compatible-v1",
            "stage": "prod", "source_commit": fake.claim.source_commit,
            "candidate_digest": fake.claim.candidate_digest, "previous_digest": fake.claim.previous_digest,
            "dev_evidence_sha256": hashlib.sha256(dev).hexdigest(), "expires_at": fake.claim.expires_at,
            "task013_manifest_sha256": fake.evidence.manifest_sha256,
            "rollback_manifest_sha256": prior.manifest_sha256,
        })

        def run(raw_approval, raw_dev, rollback=prior):
            """Use actual target and DEV signature checks with fixture Task013 evidence."""
            adapter = SignedAnalyticsAdmission(
                lambda: fake.evidence, review_rollback=lambda: rollback,
                approval=raw_approval, approval_signature=request_signature,
                target_signers=owner_signers, dev_receipt=raw_dev,
                dev_signature=dev_signature, dev_signers=dev_signers,
            )
            return release_analytics(
                "prod", hashlib.sha256(raw_approval).hexdigest(), state=self.state,
                admission=adapter, runtime=self.runtime, deployment_enabled=True,
            )

        with self.assertRaisesRegex(DirectReleaseHold, "signer authority differs"):
            run(request.replace(b'"prod"', b'"dev"'), dev)
        with self.assertRaisesRegex(DirectReleaseHold, "signature did not verify"):
            run(request, dev.replace(digest("b").encode(), digest("c").encode()))
        with self.assertRaisesRegex(DirectReleaseHold, "rollback image lacks"):
            run(request, dev, fake.evidence)
        self.assertEqual(self.docker.switches, [])
        self.assertEqual(run(request, dev).verified_digest, digest("b"))


        dev_go, dev_go_signature, dev_policy_signers = sign(
            "dev-policy", DEV_POLICY, DEV_APPROVAL_NAMESPACE, {
                **json.loads(request), "stage": "dev", "dev_evidence_sha256": None,
            },
        )
        dev_admission = SignedAnalyticsAdmission(
            lambda: fake.evidence, review_rollback=lambda: prior,
            approval=dev_go, approval_signature=dev_go_signature,
            target_signers=dev_policy_signers,
        )
        verified, dev_approval, receipt = dev_admission.verify(hashlib.sha256(dev_go).hexdigest())
        self.assertEqual(dev_approval.stage, "dev")
        self.assertEqual(verified, fake.evidence)
        self.assertIsNone(receipt)


    def test_dev_approval_cannot_reach_the_prod_runtime(self):
        """Reject a logically valid DEV request before reading approval or state."""
        fixture = FixtureAdmission(digest("b"), digest("a"), 1)
        fixture.claim = replace(fixture.claim, stage="dev", dev_evidence_sha256=None)
        fixture.accepted = None
        with self.assertRaisesRegex(DirectReleaseHold, "installed runtime"):
            release_analytics(
                "dev", fixture.claim.approval_id, state=self.state,
                admission=fixture, runtime=self.runtime, deployment_enabled=True,
            )
        self.assertEqual(self.docker.switches, [])
        self.assertEqual(list(self.state.iterdir()), [])


    def test_immediate_known_container_exit_rolls_back(self):
        """Recover a confirmed failed candidate with an identifiable stopped container."""
        fixture = FixtureAdmission(digest("b"), digest("a"), 1)
        self.docker.exit_digest = digest("b")
        result = self.release(fixture)
        self.assertEqual(result.outcome, "rolled_back")
        self.assertEqual(result.verified_digest, digest("a"))
        self.assertEqual(self.docker.switches, [digest("b"), digest("a")])


    def test_functional_success_from_a_replaced_container_is_rejected(self):
        """A successful response cannot survive a service identity change."""
        def replaced(container):
            """Simulate replacement during the admitted probe."""
            self.assertEqual(container, self.docker.container)
            self.docker.container = "e" * 64
            return True

        self.runtime._functional_probe = replaced
        self.assertFalse(self.runtime.check(digest("a")))


    def test_unexpected_running_digest_cannot_pass_functional_check(self):
        """Reject an image replacement before using its successful response."""
        self.docker.image = IMAGE_PREFIX + digest("b")
        with patch.object(self.runtime, "_functional_probe") as probe:
            self.assertFalse(self.runtime.check(digest("a")))
            probe.assert_not_called()
