"""File: deployment/analytics_direct_admission.py

Purpose: Prepare unsigned DEV target drafts, verify Analytics target approvals
    and publish or consume a detached DEV functional receipt for the exact release.
Related: analytics_direct_release.py, analytics_signed_release_consumer.py
    analytics_direct_compose.py, analytics_direct_pilot_preflight.py and
    release/analytics_owner_source_selection.py.
A trusted installation must supply approved public signer bytes and the
original Task013 review callback. Nothing here installs trust or signs a GO.
"""
from __future__ import annotations

from collections.abc import Callable
from contextlib import ExitStack
import base64
import fcntl
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import time

from .analytics_direct_compose import AnalyticsDevPilotCompose
from .analytics_direct_pilot_preflight import JOURNAL, TRUST
from .analytics_direct_pilot_probe import PilotFixture
from .analytics_direct_release import (
    DEV_RECEIPT_FIELDS, DEV_RECEIPT_KIND, MAX_APPROVAL_SECONDS, DevAcceptance,
    DirectReleaseHold, ReleaseApproval, ReleaseResult, _run_serialized,
)
from .analytics_signed_release_consumer import AnalyticsSignedEvidenceReview
from .analytics_signed_source_pin import AnalyticsSourceReviewReceipt
from .policy import (
    APPROVED_OCI_HOST, DeploymentPolicyError, validate_digest, validate_semver,
    validate_sha256, validate_source_sha,
)
from .promotion import ANALYTICS_REPOSITORY


APPROVAL_NAMESPACE = "omnilyzer-analytics-direct-target-v1"
DEV_APPROVAL_NAMESPACE = "omnilyzer-analytics-direct-dev-target-v1"
DEV_NAMESPACE = "omnilyzer-analytics-direct-dev-v1"
OWNER = "MichaelTrueX"
DEV = "omnilyzer-analytics-dev"
DEV_POLICY = "omnilyzer-analytics-dev-policy"
_LIMIT = 8192
_TARGET_SCOPE = "analytics-application-only-rollback-compatible-v1"
_TARGET_FIELDS = frozenset({
    "scope", "stage", "source_commit", "candidate_digest", "previous_digest",
    "dev_evidence_sha256", "expires_at", "task013_manifest_sha256",
    "rollback_manifest_sha256",
})


# Section 1: Canonical data and inert DEV draft preparation.
def _canonical_record(data: dict) -> bytes:
    """Use the same canonical JSON representation for preparation and verification."""
    return (json.dumps(data, sort_keys=True, separators=(",", ":")) + "\n").encode()


def _draft_review_source(review: AnalyticsSignedEvidenceReview) -> AnalyticsSourceReviewReceipt:
    """Check the shape of an inert Task013 review, not its authenticity or acceptance."""
    if (
        type(review) is not AnalyticsSignedEvidenceReview
        or type(review.source) is not AnalyticsSourceReviewReceipt
    ):
        raise DirectReleaseHold("Task013 review identity required for DEV draft")
    source = review.source
    try:
        validate_semver(review.release_version)
        validate_sha256(review.manifest_sha256, "Task013 manifest")
        validate_source_sha(source.source_commit)
        validate_digest(source.oci_manifest_digest)
    except DeploymentPolicyError:
        raise DirectReleaseHold("invalid Task013 review identity for DEV draft") from None
    if (
        type(review.release_run_id) is not int or not 0 < review.release_run_id <= 2**63 - 1
        or review.deployment_authorized is not False
        or source.release_authorized is not False or source.deployment_authorized is not False
        or review.image != f"{APPROVED_OCI_HOST}/{ANALYTICS_REPOSITORY}@{source.oci_manifest_digest}"
    ):
        raise DirectReleaseHold("inconsistent Task013 review identity for DEV draft")
    return source


def prepare_unsigned_dev_target(
    candidate: AnalyticsSignedEvidenceReview, rollback: AnalyticsSignedEvidenceReview,
) -> bytes:
    """Prepare nine DEV target fields from two inert reviews; never sign or grant GO.

    The protected policy must independently review the original signed evidence,
    previously accepted rollback, intended target and expiry before signing.
    Only the existing admission and transaction may authorize a release.
    """
    source = _draft_review_source(candidate)
    previous = _draft_review_source(rollback)
    if source.oci_manifest_digest == previous.oci_manifest_digest:
        raise DirectReleaseHold("DEV draft requires distinct candidate and rollback images")
    return _canonical_record({
        "scope": _TARGET_SCOPE,
        "stage": "dev",
        "source_commit": source.source_commit,
        "candidate_digest": source.oci_manifest_digest,
        "previous_digest": previous.oci_manifest_digest,
        "dev_evidence_sha256": None,
        "expires_at": int(time.time()) + MAX_APPROVAL_SECONDS,
        "task013_manifest_sha256": candidate.manifest_sha256,
        "rollback_manifest_sha256": rollback.manifest_sha256,
    })


# Section 2: Closed payloads and isolated OpenSSH verification.
def _closed_record(raw: bytes, fields: set[str] | frozenset[str]) -> dict:
    """Require bounded canonical signed JSON with no unknown or duplicate fields."""
    if type(raw) is not bytes or not 0 < len(raw) <= _LIMIT:
        raise DirectReleaseHold("invalid signed release record")
    try:
        data = json.loads(raw)
        canonical = _canonical_record(data)
    except (ValueError, RecursionError):
        raise DirectReleaseHold("invalid release record encoding") from None
    if type(data) is not dict or data.keys() != fields or canonical != raw:
        raise DirectReleaseHold("release record differs from canonical schema")
    return data


def _verify_signature(
    raw: bytes, signature: bytes, signers: bytes, *, namespace: str, identity: str,
) -> None:
    """Use OpenSSH with immutable anonymous signature and public-key inputs."""
    if not all(type(value) is bytes and 0 < len(value) <= _LIMIT for value in (signature, signers)):
        raise DirectReleaseHold("invalid release signature inputs")
    prefix = f'{identity} namespaces="{namespace}" ssh-ed25519 '.encode()
    if not signers.startswith(prefix) or signers.count(b"\n") != 1 or not signers.endswith(b"\n"):
        raise DirectReleaseHold("release signer authority differs from its fixed purpose")
    try:
        with ExitStack() as closing:
            descriptors = []
            for label, data in (("direct-signature", signature), ("direct-signers", signers)):
                fd = os.memfd_create(label, os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
                closing.callback(os.close, fd)
                if os.write(fd, data) != len(data):
                    raise DirectReleaseHold("incomplete signature input")
                os.lseek(fd, 0, os.SEEK_SET)
                fcntl.fcntl(fd, fcntl.F_ADD_SEALS, (
                    fcntl.F_SEAL_WRITE | fcntl.F_SEAL_SEAL | fcntl.F_SEAL_GROW | fcntl.F_SEAL_SHRINK
                ))
                descriptors.append(fd)
            signed, authority = descriptors
            result = subprocess.run(
                ("/usr/bin/ssh-keygen", "-Y", "verify", "-f", f"/proc/self/fd/{authority}",
                 "-I", identity, "-n", namespace, "-s", f"/proc/self/fd/{signed}"),
                input=raw, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                timeout=10, pass_fds=tuple(descriptors),
                env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"}, check=False,
            )
    except (OSError, subprocess.SubprocessError):
        raise DirectReleaseHold("release signature verification unavailable") from None
    if result.returncode:
        raise DirectReleaseHold("release signature did not verify")


# Section 3: Existing target approval and PROD receipt admission.
class SignedAnalyticsAdmission:
    """Combine the original Task013 review with separate target and DEV evidence."""

    def __init__(
        self, review_task013: Callable[[], AnalyticsSignedEvidenceReview], *,
        review_rollback: Callable[[], AnalyticsSignedEvidenceReview],
        approval: bytes, approval_signature: bytes, target_signers: bytes,
        dev_receipt: bytes = b"", dev_signature: bytes = b"", dev_signers: bytes = b"",
    ) -> None:
        """Keep signer bytes and signed inputs in memory until verification."""
        self._review_task013 = review_task013
        self._review_rollback = review_rollback
        self._approval = approval
        self._approval_signature = approval_signature
        self._target_signers = target_signers
        self._dev_receipt = dev_receipt
        self._dev_signature = dev_signature
        self._dev_signers = dev_signers

    def verify(
        self, approval_id: str,
    ) -> tuple[AnalyticsSignedEvidenceReview, ReleaseApproval, DevAcceptance | None]:
        """Obtain the original verified artifact and bind it to the exact signed GO."""
        signed = _closed_record(self._approval, _TARGET_FIELDS)
        if (
            hashlib.sha256(self._approval).hexdigest() != approval_id
            or signed.pop("scope") != _TARGET_SCOPE
        ):
            raise DirectReleaseHold("target approval is not the application-only release")
        if signed["stage"] == "prod":
            namespace, identity = APPROVAL_NAMESPACE, OWNER
        elif signed["stage"] == "dev":
            namespace, identity = DEV_APPROVAL_NAMESPACE, DEV_POLICY
        else:
            raise DirectReleaseHold("unsupported Analytics release stage")
        _verify_signature(
            self._approval, self._approval_signature, self._target_signers,
            namespace=namespace, identity=identity,
        )
        reviewed = self._review_task013()
        if (
            type(reviewed) is not AnalyticsSignedEvidenceReview
            or reviewed.manifest_sha256 != signed.pop("task013_manifest_sha256")
        ):
            raise DirectReleaseHold("the original Task013 manifest differs from approval")
        rollback_manifest = signed.pop("rollback_manifest_sha256")
        approval = ReleaseApproval(approval_id=approval_id, **signed)
        dev = self._verify_dev_receipt(approval.stage, reviewed)
        rollback = self._review_rollback()
        expected_previous = f"{APPROVED_OCI_HOST}/{ANALYTICS_REPOSITORY}@{approval.previous_digest}"
        if (
            type(rollback) is not AnalyticsSignedEvidenceReview
            or rollback.manifest_sha256 != rollback_manifest
            or rollback.image != expected_previous
            or rollback.source.oci_manifest_digest != approval.previous_digest
        ):
            raise DirectReleaseHold("rollback image lacks the approved Task013 evidence")
        return reviewed, approval, dev

    def _verify_dev_receipt(
        self, stage: str, reviewed: AnalyticsSignedEvidenceReview,
    ) -> DevAcceptance | None:
        """Require the signed DEV receipt for the identical original Task013 release."""
        if stage == "dev" and not (self._dev_receipt or self._dev_signature):
            return None
        if stage != "prod":
            raise DirectReleaseHold("unexpected release stage or DEV acceptance evidence")
        data = _closed_record(self._dev_receipt, set(DEV_RECEIPT_FIELDS))
        if data["kind"] != DEV_RECEIPT_KIND:
            raise DirectReleaseHold("wrong DEV acceptance type")
        _verify_signature(
            self._dev_receipt, self._dev_signature, self._dev_signers,
            namespace=DEV_NAMESPACE, identity=DEV,
        )
        validate_sha256(data["dev_approval_id"], "DEV approval")
        if (
            data["source_commit"] != reviewed.source.source_commit
            or data["digest"] != reviewed.source.oci_manifest_digest
            or data["release_version"] != reviewed.release_version
            or type(data["release_run_id"]) is not int
            or data["release_run_id"] != reviewed.release_run_id
            or data["task013_manifest_sha256"] != reviewed.manifest_sha256
        ):
            raise DirectReleaseHold("signed DEV receipt differs from original Task013 release")
        return DevAcceptance(
            data["source_commit"], data["digest"], hashlib.sha256(self._dev_receipt).hexdigest(),
        )


# Section 4: Fixed DEV public authorities. The executor never holds a signing key.
def _require_protected_directory(path: Path) -> None:
    """Reject links and non-root or writable ancestors of pilot state and trust."""
    try:
        for directory in (*path.parents, path):
            info = directory.lstat()
            if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
                raise ValueError
    except (OSError, ValueError):
        raise DirectReleaseHold("protected pilot directory required") from None


def _pilot_authority(name: str, identity: str, namespace: str) -> tuple[bytes, bytes]:
    """Read one protected public signer and its key identity before any switch."""
    try:
        _require_protected_directory(TRUST)
        descriptor = os.open(
            TRUST / name, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK,
        )
        with os.fdopen(descriptor, "rb") as stream:
            info = os.fstat(stream.fileno())
            if (
                not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_nlink != 1
                or info.st_mode & 0o022 or not 0 < info.st_size <= _LIMIT
            ):
                raise ValueError
            signers = stream.read(_LIMIT + 1)
        prefix = f'{identity} namespaces="{namespace}" ssh-ed25519 '.encode()
        if (
            len(signers) != info.st_size or not signers.startswith(prefix)
            or not signers.endswith(b"\n") or signers.count(b"\n") != 1
            or b"\0" in signers or b"\r" in signers
        ):
            raise ValueError
        key = base64.b64decode(signers[len(prefix):-1].split(b" ", 1)[0], validate=True)
        if len(key) != 51 or not key.startswith(b"\0\0\0\x0bssh-ed25519\0\0\0\x20"):
            raise ValueError
        return signers, key
    except (OSError, ValueError):
        raise DirectReleaseHold("protected DEV pilot signer unavailable") from None


def release_verified_pilot(
    approval: bytes, approval_signature: bytes, *, fixture: PilotFixture,
    review_task013: Callable[[], AnalyticsSignedEvidenceReview],
    review_rollback: Callable[[], AnalyticsSignedEvidenceReview],
    attest_by_id: Callable[[str], bytes], deployment_enabled: bool = False,
) -> ReleaseResult:
    """Run a fresh admitted DEV update and durably pair it with a verified signature.

    Only the reviewed installation supplies the original evidence reviewers,
    synthetic fixture and bounded independent attestation transport. Its
    protected signer must reconstruct and authorize the receipt independently.
    The only value sent to it is the consumed approval ID. No signing service,
    private key, first installation, remote entry point or GO is created here.
    """
    if deployment_enabled is not True:
        raise DirectReleaseHold("direct Analytics deployment is disabled")
    if (
        type(approval) is not bytes or not 0 < len(approval) <= _LIMIT
        or not all(callable(fn) for fn in (review_task013, review_rollback, attest_by_id))
    ):
        raise DirectReleaseHold("installed DEV pilot inputs required")
    runtime = AnalyticsDevPilotCompose.with_fixture(fixture)
    runtime._require_runtime()
    _require_protected_directory(JOURNAL.parent)
    policy, policy_key = _pilot_authority(
        "target-allowed-signers", DEV_POLICY, DEV_APPROVAL_NAMESPACE,
    )
    signers, receipt_key = _pilot_authority("receipt-allowed-signers", DEV, DEV_NAMESPACE)
    if policy_key == receipt_key:
        raise DirectReleaseHold("DEV approval and receipt keys must differ")
    approval_id = hashlib.sha256(approval).hexdigest()
    admission = SignedAnalyticsAdmission(
        review_task013, review_rollback=review_rollback, approval=approval,
        approval_signature=approval_signature, target_signers=policy,
    )

    def publish(receipt: bytes) -> bytes:
        """Verify a detached attestation over the exact committed canonical bytes."""
        record = _closed_record(receipt, set(DEV_RECEIPT_FIELDS))
        if record["kind"] != DEV_RECEIPT_KIND or record["dev_approval_id"] != approval_id:
            raise DirectReleaseHold("unexpected DEV receipt")
        runtime.require_probed_container(record["digest"])
        signature = attest_by_id(approval_id)
        _verify_signature(receipt, signature, signers, namespace=DEV_NAMESPACE, identity=DEV)
        runtime.require_probed_container(record["digest"])
        return signature

    return _run_serialized(
        "dev", approval_id, state=JOURNAL, admission=admission, runtime=runtime,
        deployment_enabled=deployment_enabled, publish=publish,
    )
