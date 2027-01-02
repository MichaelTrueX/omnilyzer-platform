"""File: deployment/analytics_direct_pilot_evidence.py

Purpose: Review a protected Task013 handoff for ordinary Analytics versions,
    retaining the exact signed Analytics 0.16.1 DEV pilot restriction.
Related: analytics_signed_release_consumer.py, analytics_direct_admission.py
    and ADR 0012.
The installed caller supplies the existing trust anchors and read-only
signature verifiers. This module grants no deployment or registry authority.
"""
from __future__ import annotations

import hashlib
from pathlib import Path

from .analytics_signed_release_consumer import (
    AnalyticsSignedEvidenceError,
    AnalyticsSignedEvidenceReview,
    _analytics_archive,
    review_owner_approved_analytics_signed_evidence,
)
from .analytics_signed_source_pin import AnalyticsSourceReviewReceipt
from .policy import APPROVED_OCI_HOST, validate_digest, validate_semver, validate_source_sha
from .promotion import ANALYTICS_REPOSITORY
from .release_consumer import (
    MAX_MANIFEST_BYTES,
    OCI_MEDIA_TYPE,
    OCISignatureVerifier,
    ReleaseBlobSignatureVerifier,
    _json,
)


# Section 1: One-time pilot scope. Ordinary reviews do not use these pins.
VERSION = "0.16.1"
RUN_ID = 44025756074
SOURCE = "50540916aa6297030209082b0fd3bc5560e78519"
DIGEST = "sha256:c155f1083fdc40da14f55123b45adde82d81491a7d39ec6c81fe22d9d64853a6"
IMAGE = "oci-dev.omnilyzer.ai/omnilyzer/analytics@" + DIGEST


# Section 2: Bounded manifest and original cryptographic source review.
def _manifest_digest(oci_manifest: bytes) -> str:
    """Check the original OCI manifest grammar and hash the exact export bytes."""
    try:
        if type(oci_manifest) is not bytes or not 0 < len(oci_manifest) <= MAX_MANIFEST_BYTES:
            raise ValueError
        document = _json(
            oci_manifest, frozenset({"schemaVersion", "mediaType", "config", "layers"}),
            schema=None,
        )
        if (
            type(document["schemaVersion"]) is not int or document["schemaVersion"] != 2
            or document["mediaType"] != OCI_MEDIA_TYPE
            or type(document["config"]) is not dict or type(document["layers"]) is not list
        ):
            raise ValueError
    except (ValueError, TypeError, KeyError):
        raise AnalyticsSignedEvidenceError("invalid exported Analytics OCI manifest") from None
    return "sha256:" + hashlib.sha256(oci_manifest).hexdigest()


def _review_export(
    archive: bytes,
    digest: str,
    blob_signatures: ReleaseBlobSignatureVerifier,
    oci_signatures: OCISignatureVerifier,
    *,
    received_at: int,
    approval_file: Path,
    signature_file: Path,
) -> AnalyticsSignedEvidenceReview:
    """Use the original owner, Sigstore, scanner and OCI checks before binding bytes."""
    evidence, scanners = _analytics_archive(archive)
    checked = review_owner_approved_analytics_signed_evidence(
        evidence, scanners, blob_signatures, oci_signatures, received_at=received_at,
        approval_file=approval_file, signature_file=signature_file,
    )
    try:
        if (
            type(checked) is not AnalyticsSignedEvidenceReview
            or type(checked.source) is not AnalyticsSourceReviewReceipt
            or checked.deployment_authorized is not False
            or checked.source.release_authorized is not False
            or checked.source.deployment_authorized is not False
            or type(checked.release_run_id) is not int
            or not 0 < checked.release_run_id <= 2**63 - 1
            or validate_digest(checked.source.oci_manifest_digest) != digest
            or checked.image != f"{APPROVED_OCI_HOST}/{ANALYTICS_REPOSITORY}@{digest}"
        ):
            raise ValueError
        validate_semver(checked.release_version)
        validate_source_sha(checked.source.source_commit)
    except (ValueError, TypeError, AttributeError):
        raise AnalyticsSignedEvidenceError("Task013 export differs from verified release") from None
    return checked


def review_task013_handoff(
    archive: bytes,
    oci_manifest: bytes,
    blob_signatures: ReleaseBlobSignatureVerifier,
    oci_signatures: OCISignatureVerifier,
    *,
    received_at: int,
    approval_file: Path,
    signature_file: Path,
) -> AnalyticsSignedEvidenceReview:
    """Review an ordinary release without changing source pins for every version.

    The version, source, run and OCI identity originate in the original signed
    Task013 evidence and independently verified owner source selection, never
    in an unsigned version argument. The result is inert review evidence;
    the separately signed target approval and runtime gates still apply.
    """
    return _review_export(
        archive, _manifest_digest(oci_manifest), blob_signatures, oci_signatures,
        received_at=received_at, approval_file=approval_file, signature_file=signature_file,
    )


# Section 3: The first pilot remains explicitly scoped to the existing release.
def review_pilot_handoff(
    archive: bytes,
    oci_manifest: bytes,
    blob_signatures: ReleaseBlobSignatureVerifier,
    oci_signatures: OCISignatureVerifier,
    *,
    received_at: int,
    approval_file: Path,
    signature_file: Path,
) -> AnalyticsSignedEvidenceReview:
    """Review only the approved first pilot, not a later release."""
    digest = _manifest_digest(oci_manifest)
    if digest != DIGEST:
        raise AnalyticsSignedEvidenceError("DEV pilot OCI manifest differs from signed pin")
    checked = _review_export(
        archive, digest, blob_signatures, oci_signatures, received_at=received_at,
        approval_file=approval_file, signature_file=signature_file,
    )
    if (
        checked.release_version != VERSION or checked.release_run_id != RUN_ID
        or checked.source.source_commit != SOURCE or checked.image != IMAGE
    ):
        raise AnalyticsSignedEvidenceError("Task013 handoff differs from the approved DEV pilot pin")
    return checked
