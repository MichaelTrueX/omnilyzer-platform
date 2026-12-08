"""File: deployment/tests/test_analytics_direct_pilot_preflight.py

Purpose: Verify the DEV pilot keeps its runtime and secret paths separate.
Related: deployment/analytics_direct_pilot_preflight.py.
"""
from copy import deepcopy
from pathlib import Path
import stat
import unittest
from unittest.mock import patch

from deployment import analytics_direct_pilot_preflight as pilot


class DirectPilotPreflightTests(unittest.TestCase):
    """Exercise the rendered-profile boundaries without a Docker dependency."""

    def setUp(self):
        """Create fixed modeled Compose output matching the dedicated DEV pilot."""
        self.image = pilot.IMAGE_PREFIX + "sha256:" + "a" * 64
        self.base = {
            "services": {
                "analytics-blue": {
                    "image": self.image, "profiles": ["blue"], "restart": "unless-stopped",
                    "read_only": True, "networks": {"analytics_backend": None},
                },
            },
        }
        service = deepcopy(self.base["services"]["analytics-blue"])
        service.update(
            profiles=["pilot"], pull_policy="never", restart="no",
            ports=[{"mode": "ingress", "host_ip": "127.0.0.1", "target": 3000,
                    "published": "3147", "protocol": "tcp"}],
        )
        self.rendered = {
            "name": "omnilyzer-analytics-direct-pilot",
            "services": {"analytics-pilot": service},
            "networks": {"analytics_backend": {
                "name": "omnilyzer-analytics-backend-direct-pilot",
                "ipam": {}, "external": True,
            }},
            "secrets": {
                "ANALYTICS_" + name: {
                    "name": "omnilyzer-analytics-direct-pilot_ANALYTICS_" + name,
                    "file": "/var/lib/omnilyzer/deployment/analytics/direct-pilot/secrets/" + name,
                }
                for name in pilot.SECRET_NAMES
            },
        }

    def test_exact_separate_profile_accepted(self):
        """Permit the isolated service modeled by Compose."""
        pilot.verify_rendered_profile(self.base, self.rendered, self.image)

    def test_shared_protected_runtime_objects_rejected(self):
        """Fail closed if rendered config references the in-service project or custody."""
        for section, entry, key, value in (
            ("networks", "analytics_backend", "name", "omnilyzer-analytics-backend-dev"),
            ("secrets", "ANALYTICS_DATABASE_URL", "file",
             "/var/lib/omnilyzer/deployment/analytics/dev/secrets/DATABASE_URL"),
            ("services", "analytics-pilot", "ports", [{"host_ip": "0.0.0.0", "published": "3141"}]),
            ("services", "analytics-pilot", "read_only", False),
        ):
            with self.subTest(section=section, key=key):
                config = deepcopy(self.rendered)
                config[section][entry][key] = value
                with self.assertRaises(ValueError):
                    pilot.verify_rendered_profile(self.base, config, self.image)

    def test_mutable_image_never_reaches_compose(self):
        """Reject a tag before any Docker CLI execution."""
        with patch.object(pilot, "_render") as render:
            with self.assertRaises(ValueError):
                pilot.render_review("latest")
            render.assert_not_called()

    def test_metadata_distinguishes_access_denial(self):
        """Treat inaccessible root custody as unknown, rather than absent."""
        with patch.object(Path, "lstat", side_effect=PermissionError):
            self.assertEqual(pilot._metadata(Path("/closed"), stat.S_ISDIR, 0), "inaccessible")

    def test_journal_has_separate_exact_executor_custody(self):
        """Require a UID991 private journal, not the root-owned outer custody."""
        from types import SimpleNamespace

        for uid, mode, expected in ((991, 0o700, "present"), (0, 0o700, "invalid"),
                                    (991, 0o750, "invalid"), (991, 0o777, "invalid")):
            with self.subTest(uid=uid, mode=mode), patch.object(
                Path, "lstat", return_value=SimpleNamespace(st_uid=uid, st_mode=stat.S_IFDIR | mode),
            ):
                self.assertEqual(
                    pilot._metadata(pilot.JOURNAL, stat.S_ISDIR, 991, exact_mode=0o700),
                    expected,
                )
