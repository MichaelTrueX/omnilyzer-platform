"""File: deployment/analytics_direct_admission.py

Purpose: Verify one separately scoped Analytics target approval and, for
    PROD, the signed DEV functional acceptance for the same release.
Related: analytics_direct_release.py, analytics_signed_release_consumer.py
    and release/analytics_owner_source_selection.py.
A trusted installation must supply approved public signer bytes and the
original Task013 review callback. Nothing here installs trust or signs a GO.
"""
from __future__ import annotations

from collections.abc import Callable
from contextlib import ExitStack
import fcntl
import hashlib
import json
import os
import subprocess

from .analytics_direct_release import (
    DEV_RECEIPT_FIELDS, DEV_RECEIPT_KIND, DevAcceptance, DirectReleaseHold, ReleaseApproval,
)
from .analytics_signed_release_consumer import AnalyticsSignedEvidenceReview
from .policy import APPROVED_OCI_HOST, validate_sha256
from .promotion import ANALYTICS_REPOSITORY


APPROVAL_NAMESPACE = "omnilyzer-analytics-direct-target-v1"
DEV_APPROVAL_NAMESPACE = "omnilyzer-analytics-direct-dev-target-v1"
DEV_NAMESPACE = "omnilyzer-analytics-direct-dev-v1"
OWNER = "MichaelTrueX"
DEV = "omnilyzer-analytics-dev"
DEV_POLICY = "omnilyzer-analytics-dev-policy"
_LIMIT = 8192


def _closed_record(raw: bytes, fields: set[str]) -> dict:
    """Require bounded canonical signed JSON with no unknown or duplicate fields."""
    if type(raw) is not bytes or not 0 < len(raw) <= _LIMIT:
        raise DirectReleaseHold("invalid signed release record")
    try:
        data = json.loads(raw)
        canonical = (json.dumps(data, sort_keys=True, separators=(",", ":")) + "\n").encode()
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
        fields = {
            "scope", "stage", "source_commit", "candidate_digest", "previous_digest",
            "dev_evidence_sha256", "expires_at", "task013_manifest_sha256",
            "rollback_manifest_sha256",
        }
        signed = _closed_record(self._approval, fields)
        if (
            hashlib.sha256(self._approval).hexdigest() != approval_id
            or signed.pop("scope") != "analytics-application-only-rollback-compatible-v1"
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
