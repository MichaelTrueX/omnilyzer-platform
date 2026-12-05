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
