"""File: deployment/tests/test_analytics_direct_release.py

Purpose: Exercise two ordinary releases, functional failure, rollback and
    replay through the fixed Compose adapter and the durable release journal.
Related: deployment/analytics_direct_{release,compose,admission}.py and
    test_analytics_direct_pilot_probe.py. Only disposable test keys are used.
The Docker transport and verified admission are local fixtures.
"""
from contextlib import closing
from dataclasses import replace
import errno
import fcntl
import hashlib
import json
import os
import sqlite3
import stat
import subprocess
from pathlib import Path
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from deployment.analytics_direct_admission import (
    APPROVAL_NAMESPACE, DEV_APPROVAL_NAMESPACE, DEV_NAMESPACE, DEV_POLICY, OWNER, DEV,
    SignedAnalyticsAdmission, prepare_unsigned_dev_target,
)
from deployment import analytics_direct_admission as admission
from deployment import analytics_direct_compose as compose
from deployment.tests.test_analytics_direct_pilot_probe import FIXTURE
from deployment.analytics_direct_compose import (
    AnalyticsProdCompose, AnalyticsDevPilotCompose, DOCKER, IMAGE_PREFIX, PROJECT, SERVICE,
)
from deployment.analytics_direct_release import (
    DEV_RECEIPT_KIND, MAX_APPROVAL_SECONDS, DevAcceptance, DirectReleaseHold,
    ReleaseApproval, release_analytics,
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

        receipt_record = {
            "kind": DEV_RECEIPT_KIND,
            "source_commit": fake.claim.source_commit, "digest": fake.claim.candidate_digest,
            "release_version": fake.evidence.release_version,
            "release_run_id": fake.evidence.release_run_id,
            "task013_manifest_sha256": fake.evidence.manifest_sha256,
            "dev_approval_id": "4" * 64,
        }
        dev, dev_signature, dev_signers = sign("dev", DEV, DEV_NAMESPACE, receipt_record)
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
        # A valid signature does not make a different Task013 build acceptable.
        wrong_dev, wrong_sig, wrong_signers = sign("dev-other", DEV, DEV_NAMESPACE, {
            **receipt_record, "release_run_id": fake.evidence.release_run_id + 1,
        })
        mismatch = SignedAnalyticsAdmission(
            lambda: fake.evidence, review_rollback=lambda: prior,
            approval=request, approval_signature=request_signature, target_signers=owner_signers,
            dev_receipt=wrong_dev, dev_signature=wrong_sig, dev_signers=wrong_signers,
        )
        with self.assertRaisesRegex(DirectReleaseHold, "differs from original Task013"):
            mismatch.verify(hashlib.sha256(request).hexdigest())
        result = run(request, dev)
        self.assertEqual(result.verified_digest, digest("b"))
        self.assertIsNone(result.unsigned_dev_receipt)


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


class _DevPilotCase(unittest.TestCase):
    """Verify the fixed DEV adapter without contacting a live daemon."""

    def setUp(self):
        """Create isolated state and a fake Docker runner for the dedicated project."""
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.state = Path(temp.name)
        self.approval_expiry = int(time.time()) + 60
        self.runtime = AnalyticsDevPilotCompose(lambda cid: cid == "f" * 64)
        self.container = "f" * 64
        self.current = IMAGE_PREFIX + digest("a")
        self.switches = []
        self.calls = []
        self.runtime._runner = SimpleNamespace(run=self._run_docker)
        guard = patch.object(compose, "_require_dev_runtime")
        self.guard = guard.start()
        self.addCleanup(guard.stop)

    def _run_docker(self, argv, *, cwd, environment, timeout):
        """Reject any unexpected endpoint, project, service or command."""
        self.assertEqual(argv[:len(compose.DEV_DOCKER)], compose.DEV_DOCKER)
        self.assertEqual(cwd, compose.DEV_COMPOSE.parent)
        command = argv[len(compose.DEV_DOCKER):]
        self.calls.append(command)
        if command[:2] == ("image", "inspect"):
            return CommandResult(0, digest("d") + " " + json.dumps([command[-1]]), "")
        if command[0] == "ps":
            self.assertIn("label=com.docker.compose.project=" + compose.DEV_PROJECT, command)
            self.assertIn("label=com.docker.compose.service=" + compose.DEV_SERVICE, command)
            return CommandResult(0, self.container, "")
        if command[:2] == ("container", "inspect"):
            return CommandResult(0, self.current + " " + digest("d") + " running", "")
        if command[0] == "compose":
            self.assertEqual(command, (
                "compose", "--project-name", compose.DEV_PROJECT, "--project-directory",
                str(compose.DEV_COMPOSE.parent), "--env-file", "/dev/null", "-f",
                str(compose.DEV_COMPOSE), "--profile", "pilot", "up",
                "--detach", "--no-deps", "--no-build", "--pull", "never", compose.DEV_SERVICE,
            ))
            self.assertEqual(environment, {
                **compose.DEV_ENVIRONMENT,
                "ANALYTICS_DIRECT_PILOT_IMAGE": environment["ANALYTICS_DIRECT_PILOT_IMAGE"],
                "ANALYTICS_BLUE_IMAGE": environment["ANALYTICS_DIRECT_PILOT_IMAGE"],
                "ANALYTICS_GREEN_IMAGE": environment["ANALYTICS_DIRECT_PILOT_IMAGE"],
            })
            self.current = environment["ANALYTICS_DIRECT_PILOT_IMAGE"]
            self.switches.append(self.current.removeprefix(IMAGE_PREFIX))
            return CommandResult(0, "", "")
        raise AssertionError("unexpected DEV pilot Docker operation")

    def release(self, candidate, previous, number):
        """Use the existing transaction with a DEV-only fixture approval."""
        admitted = FixtureAdmission(candidate, previous, number)
        admitted.claim = replace(
            admitted.claim, stage="dev", dev_evidence_sha256=None,
            expires_at=self.approval_expiry,
        )
        admitted.accepted = None
        return release_analytics(
            "dev", admitted.claim.approval_id, state=self.state, admission=admitted,
            runtime=self.runtime, deployment_enabled=True,
        )


class AnalyticsDirectDevPilotTest(_DevPilotCase):
    """Exercise ordinary unsigned DEV operation with the existing adapter."""

    def test_two_dev_versions_share_the_same_transaction(self):
        """Exercise two ordinary updates with no target or platform reconfiguration."""
        self.assertEqual(self.release(digest("b"), digest("a"), 1).verified_digest, digest("b"))
        self.assertEqual(self.release(digest("c"), digest("b"), 2).verified_digest, digest("c"))
        self.assertTrue(self.release(digest("b"), digest("a"), 1).replayed)
        self.assertEqual(self.switches, [digest("b"), digest("c")])
        self.assertEqual(self.runtime.observed_digest(), digest("c"))
        self.assertGreater(self.guard.call_count, 0)

    def test_dev_probe_failure_rolls_back_without_prod_mutation(self):
        """The same verified rollback applies to the isolated DEV profile."""
        self.runtime._functional_probe = lambda cid: self.current != IMAGE_PREFIX + digest("b")
        result = self.release(digest("b"), digest("a"), 1)
        self.assertEqual((result.outcome, result.verified_digest), ("rolled_back", digest("a")))
        self.assertEqual(self.switches, [digest("b"), digest("a")])

    def test_dev_receipt_is_durable_exact_and_not_reissued_on_replay(self):
        """A successful DEV update produces one inert receipt in the same journal commit."""
        first = self.release(digest("b"), digest("a"), 1)
        self.assertIsInstance(first.unsigned_dev_receipt, bytes)
        self.assertEqual(json.loads(first.unsigned_dev_receipt), {
            "kind": DEV_RECEIPT_KIND, "source_commit": "1" * 40, "digest": digest("b"),
            "release_version": "1.0.1", "release_run_id": 1,
            "task013_manifest_sha256": "f" * 64, "dev_approval_id": "1" * 64,
        })
        with closing(sqlite3.connect(self.state / "releases.sqlite")) as journal, journal:
            row = journal.execute(
                "SELECT releases.outcome, dev_receipts.receipt FROM releases "
                "JOIN dev_receipts USING (approval) WHERE approval = ?", ("1" * 64,),
            ).fetchone()
            self.assertEqual(row, ("deployed", first.unsigned_dev_receipt))
        self.release(digest("c"), digest("b"), 2)
        replay = self.release(digest("b"), digest("a"), 1)
        self.assertTrue(replay.replayed)
        self.assertIsNone(replay.unsigned_dev_receipt)
        self.assertEqual(self.switches, [digest("b"), digest("c")])

    def test_rollback_cannot_publish_dev_receipt(self):
        """A failed candidate does not become evidence for PROD."""
        self.runtime._functional_probe = lambda cid: self.current != IMAGE_PREFIX + digest("b")
        result = self.release(digest("b"), digest("a"), 1)
        self.assertIsNone(result.unsigned_dev_receipt)
        with closing(sqlite3.connect(self.state / "releases.sqlite")) as journal, journal:
            self.assertEqual(journal.execute("SELECT count(*) FROM dev_receipts").fetchone(), (0,))

    def test_dev_receipt_commit_failure_leaves_attempt_in_progress(self):
        """An injected completion failure cannot publish evidence or rerun a deployment."""
        self.release(digest("b"), digest("a"), 1)
        with closing(sqlite3.connect(self.state / "releases.sqlite")) as journal, journal:
            journal.execute(
                "CREATE TRIGGER fixture_fail BEFORE INSERT ON dev_receipts "
                "BEGIN SELECT RAISE(ABORT, 'fixture'); END"
            )
        with self.assertRaises(sqlite3.IntegrityError):
            self.release(digest("c"), digest("b"), 2)
        with closing(sqlite3.connect(self.state / "releases.sqlite")) as journal, journal:
            self.assertEqual(journal.execute(
                "SELECT outcome FROM releases WHERE approval = ?", ("2" * 64,),
            ).fetchone(), ("in_progress",))
            self.assertEqual(journal.execute("SELECT count(*) FROM dev_receipts").fetchone(), (1,))
        with self.assertRaisesRegex(DirectReleaseHold, "requires reconciliation"):
            self.release(digest("c"), digest("b"), 2)
        self.assertEqual(self.switches, [digest("b"), digest("c")])

    def test_dev_does_not_accept_prod_or_disabled_requests(self):
        """Cross-stage and disabled requests never reach the fake Docker transport."""
        admitted = FixtureAdmission(digest("b"), digest("a"), 1)
        for stage, enabled in (("prod", True), ("dev", False)):
            with self.assertRaises(DirectReleaseHold):
                release_analytics(
                    stage, admitted.claim.approval_id, state=self.state, admission=admitted,
                    runtime=self.runtime, deployment_enabled=enabled,
                )
        self.assertEqual(self.calls, [])

    def test_failed_host_guard_prevents_any_docker_call(self):
        """The adapter does not fall back to the other host or another socket."""
        self.guard.side_effect = DirectReleaseHold("fixture host mismatch")
        with self.assertRaises(DirectReleaseHold):
            self.runtime.observed_digest()
        self.assertEqual(self.calls, [])


class AnalyticsDirectDevCustodyTest(unittest.TestCase):
    """Test actual DEV guard logic through metadata fixtures, not a real daemon."""

    def test_dev_checks_both_reviewed_compose_inputs(self):
        """Require the specific UID/GID, exact socket mode and both protected files."""
        with (
            patch.object(compose.socket, "gethostname", return_value="omnilyzerdev"),
            patch.object(compose.os, "geteuid", return_value=991),
            patch.object(compose.os, "getegid", return_value=991),
            patch.object(Path, "lstat", return_value=SimpleNamespace(
                st_mode=stat.S_IFSOCK | 0o1660, st_uid=991, st_gid=991,
            )),
            patch.object(compose, "_require_template") as template,
        ):
            compose._require_dev_runtime()
            self.assertEqual(
                [entry.args for entry in template.call_args_list],
                [(compose.DEV_BASE, compose.DEV_BASE_SHA256),
                 (compose.DEV_COMPOSE, compose.DEV_COMPOSE_SHA256)],
            )

    def test_wrong_host_and_socket_deny_before_template_read(self):
        """Reject PROD, wrong identities and changed DEV socket ownership or mode."""
        for host, uid, gid, mode, owner, group in (
            ("truexmainserver", 991, 991, 0o1660, 991, 991),
            ("omnilyzerdev", 990, 991, 0o1660, 991, 991),
            ("omnilyzerdev", 991, 990, 0o1660, 991, 991),
            ("omnilyzerdev", 991, 991, 0o1666, 991, 991),
            ("omnilyzerdev", 991, 991, 0o1660, 990, 991),
            ("omnilyzerdev", 991, 991, 0o1660, 991, 990),
        ):
            with self.subTest(host=host, uid=uid, gid=gid, mode=mode, owner=owner, group=group):
                with (
                    patch.object(compose.socket, "gethostname", return_value=host),
                    patch.object(compose.os, "geteuid", return_value=uid),
                    patch.object(compose.os, "getegid", return_value=gid),
                    patch.object(Path, "lstat", return_value=SimpleNamespace(
                        st_mode=stat.S_IFSOCK | mode, st_uid=owner, st_gid=group,
                    )),
                    patch.object(compose, "_require_template") as template,
                ):
                    with self.assertRaises(DirectReleaseHold):
                        compose._require_dev_runtime()
                    template.assert_not_called()


# Section: Inert reusable DEV target preparation, independent of any host or signature.
class UnsignedDevDraftTests(unittest.TestCase):
    """Create canonical DEV proposals from synthetic original-review projections."""

    def setUp(self):
        """Use distinct fixture releases and a fixed clock for reproducibility."""
        self.candidate = FixtureAdmission(digest("b"), digest("a"), 2).evidence
        self.previous = replace(
            FixtureAdmission(digest("a"), digest("c"), 1).evidence,
            manifest_sha256="e" * 64,
        )

    def test_ordinary_version_changes_need_no_manually_copied_fields(self):
        """Derive the exact nine fields for consecutive releases automatically."""
        with patch.object(admission.time, "time", return_value=1700000000):
            raw = prepare_unsigned_dev_target(self.candidate, self.previous)
            next_candidate = replace(
                FixtureAdmission(digest("c"), digest("b"), 3).evidence, manifest_sha256="d" * 64,
            )
            subsequent = prepare_unsigned_dev_target(next_candidate, self.candidate)
        expected = {
            "scope": "analytics-application-only-rollback-compatible-v1", "stage": "dev",
            "source_commit": "2" * 40, "candidate_digest": digest("b"),
            "previous_digest": digest("a"), "dev_evidence_sha256": None,
            "expires_at": 1700000000 + MAX_APPROVAL_SECONDS,
            "task013_manifest_sha256": "f" * 64, "rollback_manifest_sha256": "e" * 64,
        }
        self.assertEqual(raw, (json.dumps(expected, sort_keys=True, separators=(",", ":")) + "\n").encode())
        self.assertEqual(json.loads(subsequent), {
            **expected, "source_commit": "3" * 40, "candidate_digest": digest("c"),
            "previous_digest": digest("b"), "task013_manifest_sha256": "d" * 64,
            "rollback_manifest_sha256": "f" * 64,
        })

    def test_rejects_untyped_or_inconsistent_candidate_and_rollback_reviews(self):
        """Both sides must identify the expected immutable release, not arbitrary claims."""
        for side in ("candidate", "rollback"):
            review = self.candidate if side == "candidate" else self.previous
            for malformed in (
                None, {"source": review.source}, replace(review, source=None),
                replace(review, manifest_sha256="invalid"), replace(review, release_version="latest"),
                replace(review, release_run_id=True), replace(review, image="unrelated"),
                replace(review, source=replace(review.source, source_commit="invalid")),
                replace(review, source=replace(review.source, oci_manifest_digest="latest")),
            ):
                with self.subTest(side=side, value=malformed):
                    with self.assertRaises(DirectReleaseHold):
                        prepare_unsigned_dev_target(
                            malformed if side == "candidate" else self.candidate,
                            malformed if side == "rollback" else self.previous,
                        )

    def test_rejects_same_image_and_claimed_authority(self):
        """Do not turn self-asserted authorization or a no-op into a proposal."""
        for candidate, previous in (
            (self.candidate, self.candidate),
            (replace(self.candidate, deployment_authorized=True), self.previous),
            (self.candidate, replace(self.previous, deployment_authorized=True)),
            (replace(self.candidate, source=replace(self.candidate.source, release_authorized=True)), self.previous),
            (self.candidate, replace(self.previous, source=replace(self.previous.source, deployment_authorized=True))),
        ):
            with self.subTest(candidate=candidate, previous=previous):
                with self.assertRaises(DirectReleaseHold):
                    prepare_unsigned_dev_target(candidate, previous)


# Section: Signed DEV publication and compatibility with the existing PROD consumer.
class PilotPublicationTests(_DevPilotCase):
    """Use real local signatures, simulated installed custody and fake Docker."""

    def setUp(self):
        """Prepare independent target, receipt and owner keys for one DEV update."""
        super().setUp()
        self.database = self.state / "releases.sqlite"
        self.keys = {}
        for identity, namespace in (
            (DEV_POLICY, DEV_APPROVAL_NAMESPACE), (DEV, DEV_NAMESPACE), (OWNER, APPROVAL_NAMESPACE),
        ):
            key = self.state / identity
            subprocess.run(
                ("/usr/bin/ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key)),
                check=True, capture_output=True,
            )
            self.keys[identity] = (
                f'{identity} namespaces="{namespace}" '.encode() + key.with_suffix(".pub").read_bytes()
            )
        self.candidate = FixtureAdmission(digest("b"), digest("a"), 1).evidence
        self.previous = replace(
            self.candidate, image=IMAGE_PREFIX + digest("a"), manifest_sha256="e" * 64,
            source=replace(self.candidate.source, oci_manifest_digest=digest("a")),
        )
        self.target = {
            "scope": "analytics-application-only-rollback-compatible-v1",
            "stage": "dev", "source_commit": "1" * 40, "candidate_digest": digest("b"),
            "previous_digest": digest("a"), "dev_evidence_sha256": None,
            "expires_at": self.approval_expiry, "task013_manifest_sha256": "f" * 64,
            "rollback_manifest_sha256": "e" * 64,
        }
        with patch.object(admission.time, "time", return_value=self.approval_expiry - MAX_APPROVAL_SECONDS):
            self.raw = prepare_unsigned_dev_target(self.candidate, self.previous)
        self.assertEqual(self.raw, self.canonical(self.target))
        self.approval_id = hashlib.sha256(self.raw).hexdigest()
        self.target_signature = self.sign(DEV_POLICY, DEV_APPROVAL_NAMESPACE, self.raw)
        self.signed_bytes = self.canonical({
            "kind": DEV_RECEIPT_KIND, "source_commit": "1" * 40, "digest": digest("b"),
            "release_version": "1.0.1", "release_run_id": 1,
            "task013_manifest_sha256": "f" * 64, "dev_approval_id": self.approval_id,
        })
        self.requests = []
        self.enterContext(patch.object(admission, "JOURNAL", self.state))
        self.enterContext(patch.object(admission, "_require_protected_directory"))
        self.enterContext(patch.object(compose, "SubprocessCommandRunner", return_value=self.runtime._runner))
        self.probe = self.enterContext(patch.object(compose, "_run_pilot_probe", return_value=True))
        self.authority = self.enterContext(patch.object(
            admission, "_pilot_authority", side_effect=self.authority_fixture,
        ))

    def authority_fixture(self, name, identity, namespace):
        """Substitute only the installed public authority lookup."""
        self.assertIn(name, {"target-allowed-signers", "receipt-allowed-signers"})
        return self.keys[identity], self.keys[identity].split()[3]

    @staticmethod
    def canonical(record):
        """Serialize the independent test signer input with a final LF."""
        return (json.dumps(record, sort_keys=True, separators=(",", ":")) + "\n").encode()

    def sign(self, identity, namespace, raw):
        """Generate an actual detached signature without touching installed credentials."""
        return subprocess.run(
            ("/usr/bin/ssh-keygen", "-Y", "sign", "-f", str(self.state / identity), "-n", namespace),
            input=raw, check=True, capture_output=True,
        ).stdout

    def attest(self, approval_id):
        """Observe a committed row from another connection while the release lock is held."""
        self.requests.append(approval_id)
        self.assertEqual(approval_id, self.approval_id)
        with closing(sqlite3.connect(self.database)) as db:
            self.assertEqual(db.execute(
                "SELECT outcome, receipt, signature FROM releases JOIN dev_receipts USING (approval) "
                "JOIN dev_publications USING (approval) WHERE approval = ?", (approval_id,),
            ).fetchone(), ("deployed", self.signed_bytes, None))
        fd = os.open(self.state, os.O_RDONLY | os.O_DIRECTORY)
        try:
            with self.assertRaises(BlockingIOError):
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        finally:
            os.close(fd)
        return self.sign(DEV, DEV_NAMESPACE, self.signed_bytes)

    def pilot(self, *, enabled=True, provider=None):
        """Exercise the fixed fixture-bound entry point without installing anything."""
        return admission.release_verified_pilot(
            self.raw, self.target_signature, fixture=FIXTURE, deployment_enabled=enabled,
            review_task013=lambda: self.candidate, review_rollback=lambda: self.previous,
            attest_by_id=self.attest if provider is None else provider,
        )

    def test_unsigned_draft_is_inert(self):
        """A prepared target without a separately verified signature cannot be admitted."""
        consumer = SignedAnalyticsAdmission(
            lambda: self.fail("unsigned draft unexpectedly reached Task013 review"),
            review_rollback=lambda: self.fail("unsigned draft unexpectedly reached rollback review"),
            approval=self.raw, approval_signature=b"", target_signers=self.keys[DEV_POLICY],
        )
        with self.assertRaises(DirectReleaseHold):
            consumer.verify(self.approval_id)
        self.assertFalse(self.database.exists())
        self.assertEqual(self.calls, [])

    def test_signed_draft_cannot_change_original_evidence(self):
        """The existing signed consumer independently rejects changed review identities."""
        for candidate, previous in (
            (replace(self.candidate, manifest_sha256="0" * 64), self.previous),
            (self.candidate, replace(self.previous, manifest_sha256="0" * 64)),
        ):
            with self.subTest(candidate=candidate, previous=previous):
                consumer = SignedAnalyticsAdmission(
                    lambda: candidate, review_rollback=lambda: previous, approval=self.raw,
                    approval_signature=self.target_signature, target_signers=self.keys[DEV_POLICY],
                )
                with self.assertRaises(DirectReleaseHold):
                    consumer.verify(self.approval_id)
        self.assertEqual(self.switches, [])

    def test_prepared_target_expiry_is_not_extended_by_signature(self):
        """A separately signed proposal still expires before any release mutation."""
        with patch.object(admission.time, "time", return_value=self.approval_expiry + 1):
            with self.assertRaisesRegex(DirectReleaseHold, "expired"):
                self.pilot()
        self.assertEqual(self.switches, [])
        self.assertEqual(self.requests, [])

    def test_publication_verifies_with_original_prod_admission_and_never_reissues(self):
        """The owner's separate PROD approval hashes the payload, never its wrapper."""
        issued = self.pilot()
        self.assertEqual(self.probe.call_count, 2)
        self.assertEqual(issued.unsigned_dev_receipt, self.signed_bytes)
        with closing(sqlite3.connect(self.database)) as db:
            self.assertEqual(db.execute("SELECT signature FROM dev_publications").fetchall(),
                             [(issued.dev_signature,)])
        evidence_hash = hashlib.sha256(self.signed_bytes).hexdigest()
        prod = self.canonical({**self.target, "stage": "prod", "dev_evidence_sha256": evidence_hash})
        consumer = SignedAnalyticsAdmission(
            lambda: self.candidate, review_rollback=lambda: self.previous, approval=prod,
            approval_signature=self.sign(OWNER, APPROVAL_NAMESPACE, prod),
            target_signers=self.keys[OWNER], dev_receipt=issued.unsigned_dev_receipt,
            dev_signature=issued.dev_signature, dev_signers=self.keys[DEV],
        )
        verified, target, accepted = consumer.verify(hashlib.sha256(prod).hexdigest())
        self.assertEqual(verified, self.candidate)
        self.assertEqual(accepted.evidence_sha256, target.dev_evidence_sha256)
        replay = self.pilot()
        self.assertTrue(replay.replayed)
        self.assertIsNone(replay.dev_signature)
        self.assertIsNone(replay.unsigned_dev_receipt)
        self.assertEqual(self.requests, [self.approval_id])
        self.assertEqual(self.switches, [digest("b")])

    def test_rollback_never_requests_a_signature(self):
        """Only the successful candidate may reach the attestation boundary."""
        self.probe.side_effect = [True, False, True]
        result = self.pilot()
        self.assertEqual(result.outcome, "rolled_back")
        self.assertIsNone(result.dev_signature)
        self.assertEqual(self.requests, [])
        with closing(sqlite3.connect(self.database)) as db:
            self.assertEqual(db.execute("SELECT count(*) FROM dev_publications").fetchone(), (0,))

    def test_wrong_signature_consumes_attempt_and_blocks_replay(self):
        """An altered Task013 identity cannot be published or silently retried."""
        self.signed_bytes = self.signed_bytes.replace(b'"release_run_id":1', b'"release_run_id":2')
        with self.assertRaisesRegex(DirectReleaseHold, "publication requires reconciliation"):
            self.pilot(provider=lambda _: self.sign(DEV, DEV_NAMESPACE, self.signed_bytes))
        self.assert_pending()

    def assert_pending(self):
        """Confirm durable deployed state, no signature and no repeated activation."""
        with closing(sqlite3.connect(self.database)) as db:
            self.assertEqual(db.execute(
                "SELECT outcome, signature FROM releases JOIN dev_publications USING (approval)"
            ).fetchall(), [("deployed", None)])
        with self.assertRaisesRegex(DirectReleaseHold, "publication requires reconciliation"):
            self.pilot()
        self.assertEqual(self.switches, [digest("b")])
        self.assertEqual(self.requests, [])

    def test_changed_container_after_probe_cannot_publish(self):
        """Even a valid signature cannot cover a replaced service container."""
        def replacement(_):
            """Model an identical image restarted in a different container."""
            self.container = "e" * 64
            return self.sign(DEV, DEV_NAMESPACE, self.signed_bytes)

        with self.assertRaisesRegex(DirectReleaseHold, "publication requires reconciliation"):
            self.pilot(provider=replacement)
        self.assert_pending()

    def test_provider_error_is_redacted_and_preserves_the_committed_outcome(self):
        """An ambiguous provider failure cannot trigger rollback or leak details."""
        def fail(_):
            """Model an unavailable independent attestation provider."""
            raise TimeoutError("private test diagnostic")

        with self.assertRaisesRegex(DirectReleaseHold, "^DEV publication requires reconciliation$"):
            self.pilot(provider=fail)
        self.assert_pending()

    def test_corrupt_commit_stops_before_contacting_the_signer(self):
        """Make the committed payload disagree with the in-memory probe outcome."""
        with closing(sqlite3.connect(self.database)) as db:
            db.executescript("""
                CREATE TABLE dev_receipts (approval TEXT PRIMARY KEY, receipt BLOB NOT NULL);
                CREATE TRIGGER corrupt AFTER INSERT ON dev_receipts
                BEGIN UPDATE dev_receipts SET receipt = X'00'; END;
            """)
        with self.assertRaisesRegex(DirectReleaseHold, "publication requires reconciliation"):
            self.pilot()
        self.assert_pending()

    def test_disabled_missing_and_shared_authority_are_inert(self):
        """Reject a disabled request and unqualified authorities before mutation."""
        with self.assertRaisesRegex(DirectReleaseHold, "disabled"):
            self.pilot(enabled=False)
        self.authority.assert_not_called()
        self.keys[DEV] = self.keys[DEV_POLICY]
        with self.assertRaisesRegex(DirectReleaseHold, "keys must differ"):
            self.pilot()
        self.authority.side_effect = DirectReleaseHold("no trusted keys")
        with self.assertRaisesRegex(DirectReleaseHold, "no trusted keys"):
            self.pilot()
        self.assertEqual(self.calls, [])
        self.assertFalse(self.database.exists())

    def test_deleted_pending_marker_cannot_complete_or_chain_another_release(self):
        """An interrupted first commit must retain the consumed in-progress row."""
        with closing(sqlite3.connect(self.database)) as db:
            db.executescript("""
                CREATE TABLE dev_publications (approval TEXT PRIMARY KEY, signature BLOB);
                CREATE TRIGGER discard AFTER INSERT ON dev_publications
                BEGIN DELETE FROM dev_publications; END;
            """)
        with self.assertRaisesRegex(DirectReleaseHold, "lost its pending publication"):
            self.pilot()
        with closing(sqlite3.connect(self.database)) as db:
            self.assertEqual(db.execute("SELECT outcome FROM releases").fetchall(), [("in_progress",)])
            self.assertEqual(db.execute("SELECT count(*) FROM dev_receipts").fetchone(), (0,))
        with self.assertRaisesRegex(DirectReleaseHold, "interrupted release"):
            self.release(digest("c"), digest("b"), 2)
        self.assertEqual(self.switches, [digest("b")])
        self.assertEqual(self.requests, [])

    def test_deleted_signature_rolls_back_publication_only(self):
        """A successful UPDATE count alone does not prove durable publication."""
        with closing(sqlite3.connect(self.database)) as db:
            db.executescript("""
                CREATE TABLE dev_publications (approval TEXT PRIMARY KEY, signature BLOB);
                CREATE TRIGGER discard AFTER UPDATE ON dev_publications
                BEGIN DELETE FROM dev_publications; END;
            """)
        with self.assertRaisesRegex(DirectReleaseHold, "publication requires reconciliation"):
            self.pilot(provider=lambda _: self.sign(DEV, DEV_NAMESPACE, self.signed_bytes))
        self.assert_pending()

    def test_untrusted_database_and_sidecars_are_rejected_before_activation(self):
        """Never follow a link to an alternate SQLite database or journal."""
        for suffix in ("", "-journal", "-wal", "-shm"):
            with self.subTest(suffix=suffix):
                path = Path(str(self.database) + suffix)
                path.symlink_to(self.state / "absent")
                with self.assertRaisesRegex(DirectReleaseHold, "private release database"):
                    self.pilot()
                path.unlink()
        self.database.touch()
        os.link(self.database, self.state / "duplicate")
        with self.assertRaisesRegex(DirectReleaseHold, "private release database"):
            self.pilot()
        self.assertEqual(self.switches, [])
        self.assertEqual(self.requests, [])

    def test_other_signing_purpose_is_rejected(self):
        """Even the correct receipt key cannot substitute a DEV target signature."""
        with self.assertRaisesRegex(DirectReleaseHold, "publication requires reconciliation"):
            self.pilot(provider=lambda _: self.sign(DEV, DEV_APPROVAL_NAMESPACE, self.signed_bytes))
        self.assert_pending()


class InstalledAuthorityTests(unittest.TestCase):
    """Check public authority parsing independently of the fake pilot install."""

    def test_outer_custody_rejects_foreign_writable_or_linked_directory(self):
        """Every ancestor must be protected, even when the leaf is private."""
        for uid, mode in ((991, stat.S_IFDIR | 0o700), (0, stat.S_IFDIR | 0o775),
                          (0, stat.S_IFLNK | 0o777)):
            with self.subTest(uid=uid, mode=mode), patch.object(
                Path, "lstat", return_value=SimpleNamespace(st_uid=uid, st_mode=mode),
            ):
                with self.assertRaisesRegex(DirectReleaseHold, "protected pilot directory"):
                    admission._require_protected_directory(admission.JOURNAL.parent)

    def test_authority_requires_one_exact_public_key_and_fixed_namespace(self):
        """Use a disposable key and real files, simulating their approved owner only."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            subprocess.run(
                ("/usr/bin/ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(root / "key")),
                check=True, capture_output=True,
            )
            raw = f'{DEV} namespaces="{DEV_NAMESPACE}" '.encode() + (root / "key.pub").read_bytes()
            path = root / "receipt-allowed-signers"
            real_stat = os.fstat

            def owner(fd):
                """Model root ownership without changing test-system permissions."""
                info = real_stat(fd)
                return SimpleNamespace(
                    st_uid=0, st_mode=info.st_mode, st_size=info.st_size, st_nlink=info.st_nlink,
                )

            def read():
                """Exercise the production parser with fixed receipt purpose."""
                return admission._pilot_authority(path.name, DEV, DEV_NAMESPACE)

            with (
                patch.object(admission, "TRUST", root),
                patch.object(admission, "_require_protected_directory"),
                patch.object(os, "fstat", side_effect=owner),
            ):
                path.write_bytes(raw)
                self.assertEqual(read()[0], raw)
                for invalid in (raw + raw, raw.replace(DEV_NAMESPACE.encode(), b"other"),
                                raw.replace(raw.split()[3], b"AAAA"), raw[:-1]):
                    path.write_bytes(invalid)
                    with self.assertRaises(DirectReleaseHold):
                        read()
                path.write_bytes(raw)
                path.chmod(0o666)
                with self.assertRaises(DirectReleaseHold):
                    read()
                path.unlink()
                path.symlink_to(root / "key.pub")
                with self.assertRaises(DirectReleaseHold):
                    read()
