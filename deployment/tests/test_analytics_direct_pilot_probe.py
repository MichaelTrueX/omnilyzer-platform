"""File: deployment/tests/test_analytics_direct_pilot_probe.py

Purpose: Verify inert synthetic report data, the private Analytics functional
    probe and the fixed in-container transport boundary with local fixtures.
Related: deployment/analytics_direct_pilot_probe.py and analytics_direct_compose.py.
No real application, Docker endpoint, accounts or data are used.
"""
from collections import Counter
from dataclasses import replace
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import shutil
import subprocess
import threading
import unittest
from unittest.mock import patch

from deployment import analytics_direct_pilot_probe as probe
from deployment import analytics_direct_compose as compose
from deployment.analytics_direct_release import DirectReleaseHold


# Section: A nonempty disposable two-Workspace reporting fixture.
FIXTURE = probe.PilotFixture(
    "qa@example.invalid", "synthetic-fixture-only-123", 42,
    "00000000-0000-4000-8000-000000000001",
    "00000000-0000-4000-8000-000000000002", 3, 2, "/qa/report",
)
TOKEN = "fixture.access.token"


class SeedPlanTests(unittest.TestCase):
    """The report fixture and portable seed data use one source of truth."""

    def test_exact_report_payloads(self):
        """Count real product event fields, including repeated session IDs."""
        for fixture in (FIXTURE, replace(FIXTURE, pageviews=1, sessions=1),
                        replace(FIXTURE, pageviews=5, sessions=4)):
            with self.subTest(pageviews=fixture.pageviews, sessions=fixture.sessions):
                events = probe.prepare_synthetic_report_events(fixture)
                self.assertEqual(len(events), fixture.pageviews)
                self.assertEqual(len({event["sessionId"] for event in events}), fixture.sessions)
                self.assertTrue(all(set(event) == {"eventType", "path", "sessionId"}
                                    and event["eventType"] == "pageview"
                                    and event["path"] == fixture.path for event in events))
                self.assertEqual(events, probe.prepare_synthetic_report_events(fixture))
                output = json.dumps(events)
                for excluded in (fixture.password, fixture.email, fixture.workspace,
                                 fixture.foreign_workspace):
                    self.assertNotIn(excluded, output)

    def test_invalid_fixtures_are_rejected_without_seed_data(self):
        """Do not prepare events for arbitrary users, invalid counts or paths."""
        for fixture in (None, replace(FIXTURE, email="real@example.com"),
                        replace(FIXTURE, pageviews=0), replace(FIXTURE, sessions=4),
                        replace(FIXTURE, path="/other/report"),
                        replace(FIXTURE, foreign_workspace=FIXTURE.workspace)):
            with self.subTest(fixture=type(fixture).__name__):
                with self.assertRaises(DirectReleaseHold):
                    probe.prepare_synthetic_report_events(fixture)


class TransportTests(unittest.TestCase):
    """Require fixed argv, stdin-only fixture and explicit result markers."""

    def test_fixed_transport_and_sanitized_output(self):
        """The fixture is not in argv and nothing but a verified marker is accepted."""
        with patch.object(probe.subprocess, "run", return_value=subprocess.CompletedProcess(
            [], 0, b"ANALYTICS_PILOT_PROBE_PASS\n",
        )) as run:
            self.assertTrue(probe._run_pilot_probe(
                compose.DEV_DOCKER, "f" * 64, FIXTURE, compose.DEV_ENVIRONMENT,
            ))
            args, kwargs = run.call_args
            self.assertEqual(args[0][:7], (
                *compose.DEV_DOCKER, "exec", "--interactive", "--user", "10001:10001",
            ))
            self.assertEqual(args[0][7:10], ("f" * 64, "/usr/local/bin/node", "--input-type=commonjs"))
            self.assertNotIn(FIXTURE.password, " ".join(args[0]))
            self.assertNotIn(FIXTURE.email, " ".join(args[0]))
            self.assertEqual(json.loads(kwargs["input"])["email"], FIXTURE.email)
            self.assertEqual(kwargs["stderr"], subprocess.DEVNULL)

    def test_invalid_inputs_and_ambiguous_results_deny(self):
        """No alternate Docker endpoint, real account or ambiguous result is accepted."""
        with patch.object(probe.subprocess, "run") as run:
            for docker, container, fixture in (
                (compose.DOCKER, "f" * 64, FIXTURE),
                (compose.DEV_DOCKER, "other", FIXTURE),
                (compose.DEV_DOCKER, "f" * 64, replace(FIXTURE, email="real@example.com")),
                (compose.DEV_DOCKER, "f" * 64, replace(FIXTURE, foreign_workspace=FIXTURE.workspace)),
                (compose.DEV_DOCKER, "f" * 64, replace(FIXTURE, pageviews=0)),
            ):
                with self.assertRaises(DirectReleaseHold):
                    probe._run_pilot_probe(docker, container, fixture, compose.DEV_ENVIRONMENT)
            run.assert_not_called()
            for code, stdout in (
                (0, b"arbitrary response"), (1, b"ANALYTICS_PILOT_PROBE_HOLD\n"),
                (2, b"ANALYTICS_PILOT_PROBE_PASS\n"),
            ):
                run.return_value = subprocess.CompletedProcess([], code, stdout)
                with self.assertRaises(DirectReleaseHold):
                    probe._run_pilot_probe(compose.DEV_DOCKER, "f" * 64, FIXTURE, compose.DEV_ENVIRONMENT)
            run.return_value = subprocess.CompletedProcess([], 1, b"ANALYTICS_PILOT_PROBE_FAIL\n")
            self.assertFalse(probe._run_pilot_probe(
                compose.DEV_DOCKER, "f" * 64, FIXTURE, compose.DEV_ENVIRONMENT,
            ))
        self.assertNotIn(FIXTURE.password, repr(FIXTURE))

    def test_adapter_binds_exact_container_before_probe(self):
        """The real probe cannot be called for another service."""
        runtime = compose.AnalyticsDevPilotCompose.with_fixture(FIXTURE)
        with (
            patch.object(runtime, "_observe", return_value=("a" * 64, "sha256:" + "b" * 64, "running")),
            patch.object(runtime, "_require_runtime"),
            patch.object(compose, "_run_pilot_probe", return_value=True) as execute,
        ):
            with self.assertRaises(DirectReleaseHold):
                runtime._functional_probe("f" * 64)
            execute.assert_not_called()
            self.assertTrue(runtime._functional_probe("a" * 64))
            execute.assert_called_once_with(compose.DEV_DOCKER, "a" * 64, FIXTURE, compose.DEV_ENVIRONMENT)


@unittest.skipUnless(shutil.which("node"), "Node required for actual local HTTP probe")
class HttpFixtureTests(unittest.TestCase):
    """Run the actual Node journey with one test-only ephemeral-port substitution."""

    def exercise(self, fault=None):
        """Serve a closed synthetic API; retain only the request sequence."""
        calls = []
        active = False
        events = probe.prepare_synthetic_report_events(FIXTURE)
        pageviews = len(events)
        sessions = len({event["sessionId"] for event in events})
        top_pages = [{"path": path, "views": views} for path, views in
                     Counter(event["path"] for event in events).most_common()]
        user = {"id": FIXTURE.user_id, "email": FIXTURE.email}
        owner_path = f"/api/v1/workspaces/{FIXTURE.workspace}/summary?timeframe=7d"
        foreign_path = f"/api/v1/workspaces/{FIXTURE.foreign_workspace}/summary?timeframe=7d"

        class Handler(BaseHTTPRequestHandler):
            """A disposable HTTP fixture, not an implementation of the product."""

            def log_message(self, *_):
                """Never print credentials or request data."""

            def reply(self, status, value):
                """Return the exact small JSON shape."""
                raw = json.dumps(value).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_GET(self):
                """Exercise authenticated, unauthorized and tenant-denial cases."""
                authenticated = active and self.headers.get("Authorization") == "Bearer " + TOKEN
                calls.append((self.command, self.path, authenticated))
                if self.path == "/livez":
                    return self.reply(200, {"status": "ok"})
                if self.path == "/readyz":
                    return self.reply(200, {"status": "ready"})
                if not authenticated:
                    return self.reply(401, {"success": False})
                if self.path == "/api/v1/auth/me":
                    return self.reply(200, {"success": True, "user": user})
                if self.path == "/api/v1/workspaces":
                    return self.reply(200, {"success": True, "workspaces": [
                        {"id": FIXTURE.workspace, "role": "owner"},
                    ]})
                if self.path == owner_path:
                    return self.reply(200, {
                        "success": True, "timeframe": "7d",
                        "pageviews": 0 if fault == "report" else pageviews,
                        "uniqueSessions": sessions,
                        "topPages": top_pages,
                    })
                if self.path == foreign_path:
                    return self.reply(200 if fault == "foreign" else 403, {"success": fault == "foreign"})
                return self.reply(404, {"success": False})

            def do_POST(self):
                """Verify one login and one cleanup with synthetic credentials."""
                nonlocal active
                authenticated = active and self.headers.get("Authorization") == "Bearer " + TOKEN
                calls.append((self.command, self.path, authenticated))
                if self.path == "/api/v1/auth/login":
                    body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                    if body != {"email": FIXTURE.email, "password": FIXTURE.password}:
                        return self.reply(401, {"success": False})
                    active = True
                    return self.reply(200, {"success": True, "user": user, "accessToken": TOKEN})
                if self.path == "/api/v1/auth/logout" and authenticated:
                    if fault == "logout":
                        return self.reply(503, {"success": False})
                    active = False
                    return self.reply(200, {"success": True})
                return self.reply(404, {"success": False})

        with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
            worker = threading.Thread(target=server.serve_forever, daemon=True)
            worker.start()
            try:
                raw = json.dumps({
                    name: getattr(FIXTURE, name) for name in FIXTURE.__dataclass_fields__
                }).encode()
                self.assertEqual(probe._PROBE_JS.count("http://127.0.0.1:3000"), 1)
                program = probe._PROBE_JS.replace(
                    "http://127.0.0.1:3000", f"http://127.0.0.1:{server.server_port}",
                )
                result = subprocess.run(
                    (shutil.which("node"), "--input-type=commonjs", "-e", program),
                    input=raw, capture_output=True, timeout=20, check=False,
                )
            finally:
                server.shutdown()
                worker.join()
        self.assertEqual(result.stderr, b"")
        self.assertNotIn(FIXTURE.password.encode(), result.stdout)
        self.assertNotIn(TOKEN.encode(), result.stdout)
        self.assertEqual(sum(c[1] == "/api/v1/auth/login" for c in calls), 1)
        self.assertEqual(sum(c[1] == "/api/v1/auth/logout" for c in calls), 1)
        return result, active, calls

    def test_real_http_success_requires_report_isolation_and_revocation(self):
        """The exact journey verifies all nine checks and revokes its session."""
        result, active, calls = self.exercise()
        self.assertEqual((result.returncode, result.stdout), (0, b"ANALYTICS_PILOT_PROBE_PASS\n"))
        self.assertFalse(active)
        self.assertEqual(calls[-1], ("GET", "/api/v1/auth/me", False))
        self.assertIn(("GET", f"/api/v1/workspaces/{FIXTURE.foreign_workspace}/summary?timeframe=7d", True), calls)

    def test_bad_report_or_foreign_access_never_accepted(self):
        """A healthy app with wrong data or tenant access fails and logs out."""
        for fault in ("report", "foreign"):
            with self.subTest(fault=fault):
                result, active, _ = self.exercise(fault)
                self.assertEqual((result.returncode, result.stdout), (1, b"ANALYTICS_PILOT_PROBE_FAIL\n"))
                self.assertFalse(active)

    def test_uncertain_session_cleanup_holds_instead_of_returning_success(self):
        """A good report cannot mask failed revocation."""
        result, active, _ = self.exercise("logout")
        self.assertEqual((result.returncode, result.stdout), (2, b"ANALYTICS_PILOT_PROBE_HOLD\n"))
        self.assertTrue(active)
