"""File: deployment/analytics_direct_release.py

Purpose: Run one already authorized Analytics application release on an
    existing host, with a durable outcome and no release-platform upgrade.
Related: analytics_signed_release_consumer.py, analytics_direct_compose.py,
    analytics_direct_admission.py, direct_dev_prod_preflight.py and ADR 0012.
Security: No CLI or service invokes this module. Installed admission must
    verify real Task013 evidence, DEV acceptance and stage-specific authority.
"""
from __future__ import annotations

from collections.abc import Callable
from contextlib import closing
from dataclasses import asdict, dataclass
import fcntl
import json
import os
from pathlib import Path
import sqlite3
import stat
import time
from typing import Protocol

from .analytics_signed_release_consumer import AnalyticsSignedEvidenceReview
from .analytics_signed_source_pin import AnalyticsSourceReviewReceipt
from .policy import (
    APPROVED_OCI_HOST, validate_digest, validate_semver, validate_sha256, validate_source_sha,
)
from .promotion import ANALYTICS_REPOSITORY


MAX_APPROVAL_SECONDS = 15 * 60
DEV_RECEIPT_KIND = "analytics-dev-functional-acceptance-v2"
DEV_RECEIPT_FIELDS = frozenset({
    "kind", "source_commit", "digest", "release_version",
    "release_run_id", "task013_manifest_sha256", "dev_approval_id",
})


class DirectReleaseHold(RuntimeError):
    """A release cannot safely advance through this operator."""


@dataclass(frozen=True, slots=True)
class ReleaseApproval:
    """Projection of a verified, short-lived target approval, never raw request data."""

    approval_id: str
    stage: str
    source_commit: str
    candidate_digest: str
    previous_digest: str
    dev_evidence_sha256: str | None
    expires_at: int


@dataclass(frozen=True, slots=True)
class DevAcceptance:
    """Projection of a verified successful, functional DEV acceptance receipt."""

    source_commit: str
    digest: str
    evidence_sha256: str


class Admission(Protocol):
    """Trusted local adapter. It must establish authority independently."""

    def verify(
        self, approval_id: str,
    ) -> tuple[AnalyticsSignedEvidenceReview, ReleaseApproval, DevAcceptance | None]:
        """Verify immutable evidence and stage-specific approval; deny on failure."""


class Runtime(Protocol):
    """One fixed Analytics service, with no database or ingress mutation."""

    @property
    def stage(self) -> str:
        """Return the installed service's fixed target stage."""

    def verify_images(self, candidate: str, previous: str) -> None:
        """Require both exact images locally, ready for activation or rollback."""

    def observed_digest(self) -> str:
        """Return the observed digest of the sole current Analytics container."""

    def activate(self, digest: str) -> None:
        """Replace the fixed Analytics container using the digest already present."""

    def check(self, expected_digest: str) -> bool:
        """Check the user journey and readiness for the exact expected image."""


@dataclass(frozen=True, slots=True)
class ReleaseResult:
    """Keep canonical receipt bytes separate from the optional detached signature."""

    outcome: str
    verified_digest: str
    replayed: bool = False
    unsigned_dev_receipt: bytes | None = None
    dev_signature: bytes | None = None


def validate_admission(
    approval_id: str, stage: str, evidence: AnalyticsSignedEvidenceReview,
    approval: ReleaseApproval, dev: DevAcceptance | None,
) -> None:
    """Bind source, OCI identity, rollback and DEV acceptance at use time."""
    if type(evidence) is not AnalyticsSignedEvidenceReview or type(approval) is not ReleaseApproval:
        raise DirectReleaseHold("trusted release evidence required")
    validate_sha256(approval_id, "approval_id")
    validate_semver(evidence.release_version)
    validate_sha256(evidence.manifest_sha256, "Task013 manifest")
    if (
        type(evidence.release_run_id) is not int
        or not 0 < evidence.release_run_id <= 2**63 - 1
        or evidence.deployment_authorized is not False
    ):
        raise DirectReleaseHold("original Task013 review identity required")
    validate_source_sha(approval.source_commit)
    validate_digest(approval.candidate_digest)
    validate_digest(approval.previous_digest)
    source = evidence.source
    image = f"{APPROVED_OCI_HOST}/{ANALYTICS_REPOSITORY}@{approval.candidate_digest}"
    if (
        stage not in ("dev", "prod") or approval.stage != stage
        or approval.approval_id != approval_id or type(approval.expires_at) is not int
        or approval.candidate_digest == approval.previous_digest
        or type(source) is not AnalyticsSourceReviewReceipt
        or source.release_authorized is not False
        or source.deployment_authorized is not False
        or source.source_commit != approval.source_commit
        or source.oci_manifest_digest != approval.candidate_digest
        or evidence.image != image
    ):
        raise DirectReleaseHold("release identity differs from target approval")
    if stage == "prod":
        if type(dev) is not DevAcceptance:
            raise DirectReleaseHold("verified DEV acceptance required")
        validate_sha256(dev.evidence_sha256, "DEV acceptance")
        if (
            dev.source_commit != approval.source_commit or dev.digest != approval.candidate_digest
            or dev.evidence_sha256 != approval.dev_evidence_sha256
        ):
            raise DirectReleaseHold("PROD approval differs from verified DEV acceptance")
    elif dev is not None or approval.dev_evidence_sha256 is not None:
        raise DirectReleaseHold("DEV admission must use a DEV-scoped approval")


def release_analytics(
    stage: str, approval_id: str, *, state: Path, admission: Admission, runtime: Runtime,
    deployment_enabled: bool = False,
) -> ReleaseResult:
    """Serialize one release, consume approval before mutation and fail closed on ambiguity."""
    return _run_serialized(
        stage, approval_id, state=state, admission=admission, runtime=runtime,
        deployment_enabled=deployment_enabled, publish=None,
    )


def _run_serialized(
    stage: str, approval_id: str, *, state: Path, admission: Admission, runtime: Runtime,
    deployment_enabled: bool, publish: Callable[[bytes], bytes] | None,
) -> ReleaseResult:
    """Keep the private pilot's optional attestation inside the existing lock."""
    if deployment_enabled is not True:
        raise DirectReleaseHold("direct Analytics deployment is disabled")
    if publish is not None and stage != "dev":
        raise DirectReleaseHold("receipt publication is DEV only")
    if stage != runtime.stage:
        raise DirectReleaseHold("requested stage differs from the installed runtime")
    fd = os.open(state, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        info = os.fstat(fd)
        if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700:
            raise DirectReleaseHold("private release state directory required")
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise DirectReleaseHold("an Analytics release already holds the local lock") from None
        return _release_locked(stage, approval_id, state, fd, admission, runtime, publish)
    finally:
        os.close(fd)


def _require_current_approval(approval: ReleaseApproval) -> None:
    """Require a short-lived GO at preflight and again before consuming it."""
    remaining = approval.expires_at - int(time.time())
    if remaining <= 0:
        raise DirectReleaseHold("target approval expired")
    if remaining > MAX_APPROVAL_SECONDS:
        raise DirectReleaseHold("target approval expiry exceeds fifteen minutes")


# Section: Canonical unsigned DEV acceptance and durable publication.
def _unsigned_dev_receipt(
    evidence: AnalyticsSignedEvidenceReview, approval: ReleaseApproval, result: ReleaseResult,
) -> bytes | None:
    """Project only a fresh, successful DEV transaction into its exact receipt.

    Called under the release lock after functional acceptance, before the
    atomic journal completion. This supplies no signature or release grant.
    """
    if (
        approval.stage != "dev" or result.outcome != "deployed"
        or result.replayed or result.verified_digest != approval.candidate_digest
    ):
        return None
    record = {
        "kind": DEV_RECEIPT_KIND,
        "source_commit": approval.source_commit,
        "digest": approval.candidate_digest,
        "release_version": evidence.release_version,
        "release_run_id": evidence.release_run_id,
        "task013_manifest_sha256": evidence.manifest_sha256,
        "dev_approval_id": approval.approval_id,
    }
    return (json.dumps(record, sort_keys=True, separators=(",", ":")) + "\n").encode()


def _require_private_database(state_fd: int) -> None:
    """Allow only private, regular executor-owned SQLite files under the lock."""
    for suffix in ("", "-journal", "-wal", "-shm"):
        try:
            info = os.stat("releases.sqlite" + suffix, dir_fd=state_fd, follow_symlinks=False)
        except FileNotFoundError:
            continue
        if (
            not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
            or info.st_uid != os.geteuid() or info.st_mode & 0o022
        ):
            raise DirectReleaseHold("private release database required")


def _release_locked(
    stage: str, approval_id: str, state: Path, state_fd: int,
    admission: Admission, runtime: Runtime, publish: Callable[[bytes], bytes] | None,
) -> ReleaseResult:
    """Track the entire operation under one host-local lock and journal."""
    validate_sha256(approval_id, "approval_id")
    evidence, approval, dev = admission.verify(approval_id)
    validate_admission(approval_id, stage, evidence, approval, dev)
    identity = json.dumps({
        "approval": asdict(approval),
        "release_version": evidence.release_version,
        "release_run_id": evidence.release_run_id,
        "task013_manifest_sha256": evidence.manifest_sha256,
    }, sort_keys=True, separators=(",", ":"))
    if publish is not None:
        _require_private_database(state_fd)
    with closing(sqlite3.connect(state / "releases.sqlite")) as journal:
        journal.execute("PRAGMA synchronous=FULL")
        journal.execute(
            "CREATE TABLE IF NOT EXISTS releases (approval TEXT PRIMARY KEY, "
            "binding TEXT NOT NULL, outcome TEXT NOT NULL, active_digest TEXT NOT NULL)"
        )
        if stage == "dev":
            journal.execute(
                "CREATE TABLE IF NOT EXISTS dev_receipts ("
                "approval TEXT PRIMARY KEY, receipt BLOB NOT NULL)"
            )
            # NULL means a committed deployment still lacks verified publication.
            # Never re-sign or chain an update through an ambiguous completion.
            journal.execute(
                "CREATE TABLE IF NOT EXISTS dev_publications ("
                "approval TEXT PRIMARY KEY, signature BLOB)"
            )
            if journal.execute(
                "SELECT 1 FROM dev_publications WHERE signature IS NULL LIMIT 1"
            ).fetchone():
                raise DirectReleaseHold("DEV publication requires reconciliation")
        if journal.execute("SELECT 1 FROM releases WHERE outcome = 'in_progress'").fetchone():
            raise DirectReleaseHold("an interrupted release requires reconciliation")
        existing = journal.execute(
            "SELECT binding, outcome, active_digest FROM releases WHERE approval = ?", (approval_id,),
        ).fetchone()
        if existing is not None:
            if existing[0] != identity:
                raise DirectReleaseHold("saved approval binding differs")
            if existing[1:] not in (
                ("deployed", approval.candidate_digest),
                ("rolled_back", approval.previous_digest),
            ):
                raise DirectReleaseHold("saved release outcome differs")
            # A replay is historical. It never publishes a new DEV receipt.
            return ReleaseResult(existing[1], existing[2], replayed=True)
        _require_current_approval(approval)
        runtime.verify_images(approval.candidate_digest, approval.previous_digest)
        if runtime.check(approval.previous_digest) is not True:
            raise DirectReleaseHold("the approved rollback version is not live and healthy")
        _require_current_approval(approval)
        with journal:
            journal.execute(
                "INSERT INTO releases VALUES (?, ?, 'in_progress', ?)",
                (approval_id, identity, approval.previous_digest),
            )
        os.fsync(state_fd)
        result = _activate(runtime, approval)
        receipt = _unsigned_dev_receipt(evidence, approval, result)
        with journal:
            if receipt is not None:
                journal.execute("INSERT INTO dev_receipts VALUES (?, ?)", (approval_id, receipt))
                if publish is not None:
                    journal.execute("INSERT INTO dev_publications VALUES (?, NULL)", (approval_id,))
            changed = journal.execute(
                "UPDATE releases SET outcome = ?, active_digest = ? "
                "WHERE approval = ? AND outcome = 'in_progress'",
                (result.outcome, result.verified_digest, approval_id),
            )
            if changed.rowcount != 1:
                raise DirectReleaseHold("release completion lost its journal binding")
            # A missing or prefilled marker must leave the consumed operation
            # in progress. A later attempt must never skip reconciliation.
            if receipt is not None and publish is not None:
                pending = journal.execute(
                    "SELECT signature FROM dev_publications WHERE approval = ?", (approval_id,),
                ).fetchmany(2)
                if pending != [(None,)]:
                    raise DirectReleaseHold("release completion lost its pending publication")
        # SQLite commits both outcome and receipt or neither. No bytes escape
        # the transaction before that durable completion succeeds.
        signature = None
        if receipt is not None and publish is not None:
            signature = _publish_committed(
                journal, approval, identity, receipt, publish,
            )
        return ReleaseResult(
            result.outcome, result.verified_digest, unsigned_dev_receipt=receipt,
            dev_signature=signature,
        )


def _publish_committed(
    journal: sqlite3.Connection, approval: ReleaseApproval, identity: str,
    receipt: bytes, publish: Callable[[bytes], bytes],
) -> bytes:
    """Publish only the exact fresh commit. Leave uncertain attempts pending."""
    lookup = (
        "SELECT binding, outcome, active_digest, receipt, signature FROM releases "
        "JOIN dev_receipts USING (approval) JOIN dev_publications USING (approval) "
        "WHERE approval = ?"
    )
    expected = (identity, "deployed", approval.candidate_digest, receipt)
    key = (approval.approval_id,)
    try:
        with journal:
            journal.execute("BEGIN IMMEDIATE")
            if journal.execute(lookup, key).fetchmany(2) != [(*expected, None)]:
                raise DirectReleaseHold("committed DEV evidence changed")
            _require_current_approval(approval)
            signature = publish(receipt)
            _require_current_approval(approval)
            if type(signature) is not bytes or not 0 < len(signature) <= 8192:
                raise DirectReleaseHold("missing DEV signature")
            updated = journal.execute(
                "UPDATE dev_publications SET signature = ? "
                "WHERE approval = ? AND signature IS NULL", (signature, approval.approval_id),
            )
            if (
                updated.rowcount != 1
                or journal.execute(lookup, key).fetchmany(2) != [(*expected, signature)]
            ):
                raise DirectReleaseHold("publication row changed")
    except Exception:
        # A provider exception may contain private diagnostics. The completed
        # deployment remains recorded, even if the signature commit failed.
        raise DirectReleaseHold("DEV publication requires reconciliation") from None
    return signature


def _activate(runtime: Runtime, approval: ReleaseApproval) -> ReleaseResult:
    """Activate once, or verify safe rollback after a completed but unhealthy switch.

    Exceptions from activation or observation leave the durable attempt in
    progress. A timed-out subprocess may still have changed the runtime.
    """
    runtime.activate(approval.candidate_digest)
    if runtime.observed_digest() != approval.candidate_digest:
        raise DirectReleaseHold("unexpected active digest after candidate activation")
    if runtime.check(approval.candidate_digest) is True:
        return ReleaseResult("deployed", approval.candidate_digest)
    if runtime.observed_digest() != approval.candidate_digest:
        raise DirectReleaseHold("active digest changed before rollback")
    runtime.activate(approval.previous_digest)
    if runtime.check(approval.previous_digest) is not True:
        raise DirectReleaseHold("rollback could not be verified")
    return ReleaseResult("rolled_back", approval.previous_digest)
