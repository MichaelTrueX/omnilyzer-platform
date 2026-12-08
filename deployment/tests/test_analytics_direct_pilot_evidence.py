"""File: deployment/tests/test_analytics_direct_pilot_evidence.py

Purpose: Exercise Task013 handoff binding and reject contradictory evidence.
Related: deployment/analytics_direct_pilot_evidence.py.
"""
from dataclasses import replace
import hashlib
import json
from pathlib import Path
import unittest
from unittest.mock import patch

from deployment import analytics_direct_pilot_evidence as pilot
from deployment.analytics_signed_release_consumer import (
    AnalyticsSignedEvidenceError, AnalyticsSignedEvidenceReview,
)
from deployment.analytics_signed_source_pin import AnalyticsSourceReviewReceipt
from deployment.release_consumer import OCI_MEDIA_TYPE
from deployment.tests.test_analytics_signed_release_consumer import archive, fixture


class DirectPilotEvidenceTests(unittest.TestCase):
    """Use real archive parsing and fixtures for the trusted signature reviewers."""

    def setUp(self):
        """Pin a disposable OCI manifest and fixture review result."""
        self.manifest = json.dumps({
            "schemaVersion": 2, "mediaType": OCI_MEDIA_TYPE, "config": {}, "layers": [],
        }).encode()
        self.digest = "sha256:" + hashlib.sha256(self.manifest).hexdigest()
        self.image = pilot.IMAGE.rsplit("@", 1)[0] + "@" + self.digest
        pins = patch.multiple(pilot, DIGEST=self.digest, IMAGE=self.image)
        pins.start()
        self.addCleanup(pins.stop)
        self.review = AnalyticsSignedEvidenceReview(
            pilot.VERSION, self.image, pilot.RUN_ID, "b" * 64, "c" * 64,
            AnalyticsSourceReviewReceipt(pilot.SOURCE, "a" * 40, self.digest,
                                         "d" * 64, "e" * 64, "f" * 64),
        )
        self.files, self.scanners = fixture()
        self.approval = Path("fixture-approval.json")
        self.signature = Path("fixture-approval.sig")

    def check_handoff(self, manifest=None, exported=None):
        """Send test bytes through the release-pinned handoff entry point."""
        return pilot.review_pilot_handoff(
            archive(self.files) if exported is None else exported,
            self.manifest if manifest is None else manifest, None, None,
            received_at=1, approval_file=self.approval, signature_file=self.signature,
        )

    def test_original_verifier_receives_the_parsed_export(self):
        """Pass intact archive bytes and approval paths to the original authority."""
        with patch.object(
            pilot, "review_owner_approved_analytics_signed_evidence", return_value=self.review,
        ) as verify:
            self.assertIs(self.check_handoff(), self.review)
            self.assertEqual(verify.call_args.args[1], self.scanners)
            self.assertEqual(verify.call_args.kwargs["approval_file"], self.approval)
            self.assertEqual(verify.call_args.kwargs["signature_file"], self.signature)

    def test_wrong_manifest_and_archive_fail_before_signature_review(self):
        """Refuse mismatched OCI bytes or an invalid release archive."""
        with patch.object(pilot, "review_owner_approved_analytics_signed_evidence") as verify:
            with self.assertRaises(AnalyticsSignedEvidenceError):
                self.check_handoff(manifest=b"{}")
            with self.assertRaises(AnalyticsSignedEvidenceError):
                self.check_handoff(exported=b"invalid archive")
            verify.assert_not_called()

    def test_other_build_or_host_authority_rejected(self):
        """Even a successful verifier result must match the exact review-only pin."""
        for change in (
            {"release_version": "0.16.0"}, {"release_run_id": 1}, {"image": "wrong"},
            {"source": replace(self.review.source, source_commit="1" * 40)},
            {"source": replace(self.review.source, oci_manifest_digest=pilot.DIGEST + "a")},
            {"deployment_authorized": True},
        ):
            with self.subTest(change=change), patch.object(
                pilot, "review_owner_approved_analytics_signed_evidence",
                return_value=replace(self.review, **change),
            ):
                with self.assertRaises(AnalyticsSignedEvidenceError):
                    self.check_handoff()

    def review_ordinary(self, manifest, reviewed):
        """Exercise the reusable export path with original-verifier fixture evidence."""
        with patch.object(
            pilot, "review_owner_approved_analytics_signed_evidence", return_value=reviewed,
        ) as verify:
            result = pilot.review_task013_handoff(
                archive(self.files), manifest, None, None, received_at=1,
                approval_file=self.approval, signature_file=self.signature,
            )
            self.assertEqual(verify.call_args.kwargs["approval_file"], self.approval)
            self.assertEqual(verify.call_args.kwargs["signature_file"], self.signature)
            return result

    def test_ordinary_versions_reuse_one_verifier_without_altering_pins(self):
        """Two distinct signed-review identities use the same export boundary."""
        first = self.review
        second_manifest = json.dumps({
            "schemaVersion": 2, "mediaType": OCI_MEDIA_TYPE,
            "config": {"size": 2}, "layers": [],
        }).encode()
        second_digest = "sha256:" + hashlib.sha256(second_manifest).hexdigest()
        second = replace(
            first, release_version="0.16.2", release_run_id=first.release_run_id + 1,
            image=first.image.rsplit("@", 1)[0] + "@" + second_digest,
            source=replace(first.source, source_commit="9" * 40,
                           oci_manifest_digest=second_digest),
        )
        self.assertIs(self.review_ordinary(self.manifest, first), first)
        self.assertIs(self.review_ordinary(second_manifest, second), second)
        with self.assertRaises(AnalyticsSignedEvidenceError):
            self.review_ordinary(self.manifest, second)
        with patch.object(pilot, "review_owner_approved_analytics_signed_evidence") as verify:
            with self.assertRaises(AnalyticsSignedEvidenceError):
                self.check_handoff(manifest=second_manifest)
            verify.assert_not_called()

    def test_ordinary_export_cannot_create_authority_or_mismatch_identity(self):
        """Reject altered review metadata before any target approval can use it."""
        for reviewed in (
            replace(self.review, deployment_authorized=True),
            replace(self.review, source=replace(self.review.source, release_authorized=True)),
            replace(self.review, source=replace(self.review.source, deployment_authorized=True)),
            replace(self.review, image="wrong"),
            replace(self.review, release_run_id=True),
            replace(self.review, release_run_id=0),
            replace(self.review, release_version="latest"),
            replace(self.review, source=replace(self.review.source, source_commit="0" * 40)),
        ):
            with self.subTest(reviewed=reviewed):
                with self.assertRaises(AnalyticsSignedEvidenceError):
                    self.review_ordinary(self.manifest, reviewed)

    def test_ordinary_invalid_manifest_and_archive_deny_before_review(self):
        """No original-verifier call on malformed or unbounded export inputs."""
        with patch.object(pilot, "review_owner_approved_analytics_signed_evidence") as verify:
            for manifest in (b"{}", b"", b'{"schemaVersion":2.0,"mediaType":"wrong","config":{},"layers":[]}'):
                with self.subTest(manifest=manifest):
                    with self.assertRaises(AnalyticsSignedEvidenceError):
                        pilot.review_task013_handoff(
                            archive(self.files), manifest, None, None, received_at=1,
                            approval_file=self.approval, signature_file=self.signature,
                        )
            with self.assertRaises(AnalyticsSignedEvidenceError):
                pilot.review_task013_handoff(
                    b"invalid archive", self.manifest, None, None, received_at=1,
                    approval_file=self.approval, signature_file=self.signature,
                )
            verify.assert_not_called()

    def test_ordinary_original_signature_denial_propagates(self):
        """Do not accept a manifest when the original trust verifier denies it."""
        with patch.object(
            pilot, "review_owner_approved_analytics_signed_evidence",
            side_effect=AnalyticsSignedEvidenceError("original trust denied"),
        ):
            with self.assertRaisesRegex(AnalyticsSignedEvidenceError, "original trust denied"):
                pilot.review_task013_handoff(
                    archive(self.files), self.manifest, None, None, received_at=1,
                    approval_file=self.approval, signature_file=self.signature,
                )
