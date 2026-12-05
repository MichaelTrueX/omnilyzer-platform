"""File: deployment/analytics_direct_pilot_evidence.py

Purpose: Bind a protected Task013 handoff to the signed Analytics 0.16.1 DEV
    pilot. Related: analytics_signed_release_consumer.py and ADR 0012.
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
from .release_consumer import (
    MAX_MANIFEST_BYTES,
    OCI_MEDIA_TYPE,
    OCISignatureVerifier,
    ReleaseBlobSignatureVerifier,
    _json,
)


VERSION = "0.16.1"
RUN_ID = 44025756074
SOURCE = "50540916aa6297030209082b0fd3bc5560e78519"
DIGEST = "sha256:c155f1083fdc40da14f55123b45adde82d81491a7d39ec6c81fe22d9d64853a6"
IMAGE = "oci-dev.omnilyzer.ai/omnilyzer/analytics@" + DIGEST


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
    """Review a bounded authenticated export using the original Task013 checks."""
    try:
        if (
            type(oci_manifest) is not bytes
            or not 0 < len(oci_manifest) <= MAX_MANIFEST_BYTES
            or "sha256:" + hashlib.sha256(oci_manifest).hexdigest() != DIGEST
        ):
            raise ValueError
        document = _json(
            oci_manifest, frozenset({"schemaVersion", "mediaType", "config", "layers"}),
            schema=None,
        )
        if document["schemaVersion"] != 2 or document["mediaType"] != OCI_MEDIA_TYPE:
            raise ValueError
    except (ValueError, TypeError, KeyError):
        raise AnalyticsSignedEvidenceError("DEV pilot OCI manifest differs from signed pin") from None

    evidence, scanners = _analytics_archive(archive)
    checked = review_owner_approved_analytics_signed_evidence(
        evidence, scanners, blob_signatures, oci_signatures, received_at=received_at,
        approval_file=approval_file, signature_file=signature_file,
    )
    if (
        type(checked) is not AnalyticsSignedEvidenceReview
        or checked.release_version != VERSION or checked.release_run_id != RUN_ID
        or checked.source.source_commit != SOURCE or checked.source.oci_manifest_digest != DIGEST
        or checked.image != IMAGE or checked.deployment_authorized is not False
    ):
        raise AnalyticsSignedEvidenceError("Task013 handoff differs from the approved DEV pilot pin")
    return checked
