"""File: services/identity/tests/test_school_admin.py
Purpose: Exercise the changed browser CSRF, identity-to-admin and failure
    boundaries without production data. SQL/lock evidence has a separate PG16 run.
Related: identity_bff/school_admin.py, school_admin_views.py, views.py,
    tests/run_school_admin_pg16.py, S03 PR389 SQL116.
"""
from contextlib import nullcontext
import hashlib
import json
import os
import time
import unittest
from unittest import mock

from cryptography.fernet import Fernet

# Section: Existing source-test configuration; no reachable provider or database.
os.environ.setdefault("DJANGO_SETTINGS_MODULE", "config.settings")
os.environ.setdefault("DJANGO_SECRET_KEY", "testonly_" + "x" * 60)
os.environ.setdefault("TOKEN_FERNET_KEY", Fernet.generate_key().decode())
os.environ.setdefault("PRODUCT_ORIGIN", "https://app.sumlaude.com")
os.environ.setdefault("OIDC_ISSUER", "https://login.omnilyzer.ai/realms/omnilyzer")
os.environ.setdefault("OIDC_CLIENT_ID", "sumlaude-confidential")
os.environ.setdefault("OIDC_CLIENT_SECRET", "test-client-secret")
os.environ.setdefault("SUMLAUDE_ISSUER_DSN", "postgresql://unreachable")
os.environ.setdefault("IDENTITY_PG_DATABASE", "identity_disposable")
os.environ.setdefault("IDENTITY_PG_USER", "identity_qa")
os.environ.setdefault("IDENTITY_PG_PASSWORD", "test-password")
os.environ.setdefault("IDENTITY_PG_HOST", "127.0.0.1")

import django
django.setup()
from django.conf import settings
from django.contrib.sessions.backends.cache import SessionStore
from django.contrib.sessions.backends.base import UpdateError
from django.db import DatabaseError
from django.test import Client, SimpleTestCase, override_settings
from identity_bff import issuer, oidc, school_admin

ORG = "11111111-1111-4111-8111-111111111111"
PROGRAM = "22222222-2222-4222-8222-222222222222"
EDITION = "33333333-3333-4333-8333-333333333333"
OPERATION = "44444444-4444-4444-8444-444444444444"
RESULT = "55555555-5555-4555-8555-555555555555"
ORIGIN = "https://app.sumlaude.com"
ISSUER = "https://login.omnilyzer.ai/realms/omnilyzer"
ROUTE = f"/api/valoria/school-admin/organizations/{ORG}/programs/{PROGRAM}/curriculum"


def principal():
    """Use a complete nonnumeric subject that cannot masquerade as user ID."""
    return {"issuer": ISSUER, "sub": "school-admin|opaque/subject:0123456789"}


def provider_tokens():
    """Return fake server-only tokens; cryptographic CSRF middleware stays real."""
    return {"access_token": "fake-access", "refresh_token": "fake-refresh",
            "id_token": "fake-signed-id", "expires_in": 120}


def context():
    """Create one encrypted test capability matching the server-state contract."""
    secret = "b" * 64
    return {
        "digest": hashlib.sha256(secret.encode("ascii")).hexdigest(),
        "sealed_secret": Fernet(settings.TOKEN_FERNET_KEY).encrypt(secret.encode("ascii")).decode(),
        "principal": principal(),
        "organization_id": ORG, "program_id": PROGRAM, "origin": ORIGIN,
        "expires_at": int(time.time()) + 120,
    }


@override_settings(
    SESSION_ENGINE="django.contrib.sessions.backends.cache",
    CACHES={"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}},
    REQUIRE_GTM_ADULT_CHOICE=True, SCHOOL_ADMIN_ENABLED=True, OIDC_ISSUER=ISSUER,
    GUARDIAN_EMAIL_ENABLED=False,
)
class SchoolAdminBrowserTests(SimpleTestCase):
    """Real Django exact-Origin and session-CSRF checks with fake provider/DB."""

    def setUp(self):
        """Isolate external boundaries; DB row-lock semantics belong to PG16 QA."""
        self.client = Client(enforce_csrf_checks=True, HTTP_HOST="app.sumlaude.com")
        self.state = context()
        self.patches = [
            mock.patch.object(oidc, "authorize", return_value="https://login.omnilyzer.ai/auth"),
            mock.patch.object(oidc, "exchange", return_value=provider_tokens()),
            mock.patch.object(oidc, "verify_id", return_value=principal()),
            mock.patch.object(oidc, "refresh", return_value=provider_tokens()),
            mock.patch.object(oidc, "revoke_provider", return_value=True),
            mock.patch.object(issuer, "issue", side_effect=AssertionError("no learner issuance")),
            mock.patch.object(issuer, "revoke", return_value=True),
            mock.patch.object(school_admin, "locked_identity", side_effect=lambda request: nullcontext()),
            mock.patch.object(school_admin, "issue", return_value=self.state),
            mock.patch.object(school_admin, "revoke", return_value=None),
            mock.patch.object(school_admin, "execute", side_effect=self._execute),
        ]
        self.mocks = [patch.start() for patch in self.patches]
        self.addCleanup(lambda: [patch.stop() for patch in reversed(self.patches)])

    def _execute(self, identity, state, org, program, origin, payload):
        """Keep actual principal/session/input validation before the fake DB result."""
        school_admin._principal(identity)
        school_admin._session(state, org, program, origin)
        if state.get("principal") != identity:
            raise school_admin.AdminDenied("administrator identity changed")
        action = school_admin.validate_request(payload)
        if action["action"] == "status":
            return {"activeAdoption": None, "overlays": []}
        return {"id": RESULT, "status": "draft"}

    def _login(self, client=None):
        """Complete the existing OIDC callback without any learner admission."""
        client = client or self.client
        self.assertEqual(client.get("/auth/login", secure=True).status_code, 302)
        state = client.session["transaction"]["state"]
        response = client.get("/auth/callback", {"state": state, "code": "fixture"}, secure=True)
        self.assertEqual(response.status_code, 302)
        self.assertNotIn("s03_digest", client.session)
        return client

    def _csrf(self, client=None):
        """Retrieve the real masked token backed by this Django session secret."""
        return (client or self.client).get("/auth/csrf", secure=True).json()["csrf_token"]

    def _post(self, path, payload, token=None, client=None, origin=ORIGIN, headers=None):
        """Submit a genuine same-origin JSON request through all middleware."""
        values = {"HTTP_ORIGIN": origin, **(headers or {})}
        if token is not None:
            values["HTTP_X_CSRFTOKEN"] = token
        return (client or self.client).post(
            path, json.dumps(payload), content_type="application/json",
            secure=True, **values)

    def _activate(self):
        """Activate one explicit school scope and obtain the rotated CSRF token."""
        self._login()
        old_cookie = self.client.cookies[settings.SESSION_COOKIE_NAME].value
        response = self._post("/auth/school-admin",
            {"organizationId": ORG, "programId": PROGRAM}, self._csrf())
        self.assertEqual(response.status_code, 200)
        self.assertNotEqual(old_cookie, self.client.cookies[settings.SESSION_COOKIE_NAME].value)
        return self._csrf()

    def test_verified_admin_does_not_require_learner_cookie_or_admission(self):
        """An existing full OIDC identity plus verified school authority is sufficient."""
        token = self._activate()
        response = self._post(ROUTE, {"action": "status"}, token)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json(), {"activeAdoption": None, "overlays": []})
        self.mocks[8].assert_called_once_with(principal(), ORG, PROGRAM, ORIGIN, mock.ANY)
        self.mocks[5].assert_not_called()
        self.assertNotIn("s03_digest", self.client.session)
        self.assertNotIn("csrftoken", self.client.cookies)
        for secret in ("sealed_secret", "digest", "fake-refresh", principal()["sub"]):
            self.assertNotIn(secret, response.content.decode())
        self.assertIn("no-store", response["Cache-Control"])
        self.assertEqual(response["X-Frame-Options"], "DENY")

    def test_existing_learner_onboarding_still_works_with_admin_feature_enabled(self):
        """The new lock boundary preserves the original adult learner cookie flow."""
        self.mocks[5].side_effect = None
        self.mocks[5].return_value = ("c" * 64, "d" * 64)
        self._login()
        response = self._post("/auth/age-choice", {"ageBand": "adult"}, self._csrf())
        self.assertEqual(response.status_code, 200)
        cookie = response.cookies["__Host-sumlaude_session"]
        self.assertTrue(cookie["secure"])
        self.assertTrue(cookie["httponly"])
        self.assertEqual(cookie["samesite"], "Lax")
        self.assertEqual(self.client.session["s03_digest"], "d" * 64)
        self.mocks[8].assert_not_called()
        self.assertEqual(self._post(ROUTE, {"action": "status"}, self._csrf()).status_code, 403)

    def test_explicit_minor_or_guardian_cannot_activate_admin(self):
        """A known minor/guardian learner state never permits admin activation."""
        self._login()
        for age in ("under18", "guardian"):
            session = self.client.session
            session["age_choice"] = age
            session.save()
            response = self._post("/auth/school-admin",
                {"organizationId": ORG, "programId": PROGRAM}, self._csrf())
            self.assertEqual(response.status_code, 403)
        self.mocks[8].assert_not_called()

    def test_old_csrf_is_invalid_after_login_and_admin_activation(self):
        """Both signed login and privilege activation invalidate earlier CSRF tokens."""
        anonymous = self._csrf()
        self._login()
        body = {"organizationId": ORG, "programId": PROGRAM}
        self.assertEqual(self._post("/auth/school-admin", body, anonymous).status_code, 403)
        before_admin = self._csrf()
        self.assertEqual(self._post("/auth/school-admin", body, before_admin).status_code, 200)
        self.assertEqual(self._post(ROUTE, {"action": "status"}, before_admin).status_code, 403)
        self.assertEqual(self._post(ROUTE, {"action": "status"}, self._csrf()).status_code, 200)

    def test_missing_foreign_arbitrary_and_sibling_origin_csrf_denied(self):
        """Header presence or a sibling host cannot replace the bound session secret."""
        valid = self._activate()
        foreign = self._login(Client(enforce_csrf_checks=True, HTTP_HOST="app.sumlaude.com"))
        for token in (None, "X" * 64, self._csrf(foreign)):
            self.assertEqual(self._post(ROUTE, {"action": "status"}, token).status_code, 403)
        for origin in ("https://evil.example", "https://sumlaude.com", ORIGIN + "/"):
            self.assertEqual(self._post(ROUTE, {"action": "status"}, valid, origin=origin).status_code, 403)
        self.mocks[10].assert_not_called()

    def test_anonymous_or_learner_cookie_only_cannot_become_admin(self):
        """A valid anonymous CSRF token and arbitrary product cookie grant no role."""
        token = self._csrf()
        self.client.cookies["__Host-sumlaude_session"] = "a" * 64
        self.assertEqual(self._post("/auth/school-admin",
            {"organizationId": ORG, "programId": PROGRAM}, token).status_code, 403)
        self.assertEqual(self._post(ROUTE, {"action": "status"}, token).status_code, 403)
        self.mocks[8].assert_not_called()

    def test_browser_actor_and_role_fields_rejected_headers_never_forwarded(self):
        """Scope selectors cannot carry trusted actor/role/issuer assertions."""
        token = self._activate()
        for field in ("actor", "role", "issuer", "subject", "organizationId"):
            self.assertEqual(self._post(ROUTE, {"action": "status", field: "forged"}, token).status_code, 400)
        response = self._post(ROUTE, {"action": "status"}, token,
            headers={"HTTP_X_USER_ID": "999", "HTTP_X_ROLE": "organization_admin",
                     "HTTP_AUTHORIZATION": "Bearer forged", "HTTP_X_ORGANIZATION": EDITION})
        self.assertEqual(response.status_code, 200)
        args = self.mocks[10].call_args.args
        self.assertEqual(args[0], principal())
        self.assertEqual(args[2:5], (ORG, PROGRAM, ORIGIN))

    def test_other_scope_and_expired_or_corrupted_server_capability_denied(self):
        """The server capability binds org/program/origin and its actual encrypted secret."""
        token = self._activate()
        self.assertEqual(self._post(ROUTE.replace(PROGRAM, EDITION),
            {"action": "status"}, token).status_code, 403)
        for field, value in (("expires_at", 1), ("sealed_secret", "forged"),
                             ("digest", "a" * 64), ("origin", "https://evil.example")):
            session = self.client.session
            session[school_admin.SESSION_KEY] = {**self.state, field: value}
            session.save()
            self.assertEqual(self._post(ROUTE, {"action": "status"}, token).status_code, 403)

    def test_provider_identity_change_prevents_new_capability(self):
        """Refresh must cryptographically resolve the same full issuer and subject."""
        self._login()
        self.mocks[2].return_value = {**principal(), "sub": "other-full-subject"}
        self.assertEqual(self._post("/auth/school-admin",
            {"organizationId": ORG, "programId": PROGRAM}, self._csrf()).status_code, 401)
        self.mocks[8].assert_not_called()

    def test_known_provider_rejection_revokes_previously_active_admin(self):
        """A rejected refresh cannot leave earlier administrator access usable."""
        token = self._activate()
        self.mocks[3].side_effect = oidc.IdentityError("invalid grant")
        response = self._post("/auth/school-admin",
            {"organizationId": ORG, "programId": PROGRAM}, token)
        self.assertEqual(response.status_code, 401)
        self.mocks[9].assert_called_once_with(self.state)
        self.assertNotIn(school_admin.SESSION_KEY, self.client.session)
        self.assertEqual(self._post(ROUTE, {"action": "status"}, self._csrf()).status_code, 403)

    def test_provider_rejection_and_failed_database_revoke_blocks_local_use(self):
        """Provider rejection denies local access even if remote revocation fails."""
        token = self._activate()
        self.mocks[3].side_effect = oidc.IdentityError("invalid grant")
        self.mocks[9].side_effect = school_admin.AdminUnavailable("unreachable")
        response = self._post("/auth/school-admin",
            {"organizationId": ORG, "programId": PROGRAM}, token)
        self.assertEqual(response.status_code, 503)
        self.assertTrue(self.client.session[school_admin.SESSION_KEY]["blocked"])
        self.assertEqual(self._post(ROUTE, {"action": "status"}, self._csrf()).status_code, 403)
        self.mocks[9].side_effect = None
        self.assertEqual(self._post("/auth/logout", {}, self._csrf()).status_code, 200)

    def test_admin_failure_still_attempts_learner_revocation(self):
        """Failure of either independent capability must not skip the other."""
        token = self._activate()
        session = self.client.session
        session.update({"s03_digest": "d" * 64, "age_choice": "adult"})
        session.save()
        self.mocks[3].side_effect = oidc.IdentityError("invalid grant")
        self.mocks[9].side_effect = school_admin.AdminUnavailable("unreachable")
        response = self._post("/auth/refresh", {}, token)
        self.assertEqual(response.status_code, 503)
        self.mocks[6].assert_called_once_with("d" * 64)
        self.assertTrue(self.client.session[school_admin.SESSION_KEY]["blocked"])
        self.assertEqual(self._post(ROUTE, {"action": "status"}, self._csrf()).status_code, 403)

    def test_explicit_marker_update_error_returns_controlled_503(self):
        """Deleted-session save errors do not escape as 500 or skip learner revoke."""
        token = self._activate()
        session = self.client.session
        session.update({"s03_digest": "d" * 64, "age_choice": "adult"})
        session.save()
        original = SessionStore.save
        def fail_blocked(store, *args, **kwargs):
            """Inject the explicit marker persistence failure only."""
            if store.get(school_admin.SESSION_KEY, {}).get("blocked"):
                raise UpdateError("synthetic stale session")
            return original(store, *args, **kwargs)
        with mock.patch.object(SessionStore, "save", fail_blocked), self.assertLogs(
                school_admin.__name__, level="WARNING") as logs:
            response = self._post("/auth/logout", {}, token)
        self.assertIn("category=session_update sqlstate=none", "\n".join(logs.output))
        self.assertNotIn("synthetic stale session", "\n".join(logs.output))
        self.assertEqual(response.status_code, 503)
        self.mocks[6].assert_called_once_with("d" * 64)
        self.assertNotIn("synthetic stale session", response.content.decode())
        self.mocks[9].assert_called_once_with(self.state)

    def test_logout_revokes_admin_before_clearing_browser_session(self):
        """A confirmed logout revokes its product capability before local cleanup."""
        token = self._activate()
        self.assertEqual(self._post("/auth/logout", {}, token).status_code, 200)
        self.mocks[9].assert_called_once_with(self.state)
        self.assertNotIn(school_admin.SESSION_KEY, self.client.session)
        self.assertEqual(self._post(ROUTE, {"action": "status"}, self._csrf()).status_code, 403)

    def test_failed_revocation_does_not_claim_success_or_drop_retry_state(self):
        """Keep the digest available if the independent admin revocation fails."""
        token = self._activate()
        self.mocks[9].side_effect = school_admin.AdminUnavailable("hidden DB detail")
        response = self._post("/auth/logout", {}, token)
        self.assertEqual(response.status_code, 503)
        self.assertIn(school_admin.SESSION_KEY, self.client.session)
        self.assertTrue(self.client.session[school_admin.SESSION_KEY]["blocked"])
        self.assertNotIn("hidden DB detail", response.content.decode())
        self.assertEqual(self._post(ROUTE, {"action": "status"}, self._csrf()).status_code, 403)
        self.mocks[9].side_effect = None
        self.assertEqual(self._post("/auth/logout", {}, self._csrf()).status_code, 200)
        self.assertNotIn(school_admin.SESSION_KEY, self.client.session)

    def test_django_persistence_failure_compensates_admin_issuance(self):
        """A product capability is revoked when its paired Django save fails."""
        self._login()
        token = self._csrf()
        original = SessionStore.save
        def fail_admin(store, *args, **kwargs):
            """Fail only the write containing the new administrator capability."""
            if school_admin.SESSION_KEY in store:
                raise DatabaseError("synthetic persistence failure")
            return original(store, *args, **kwargs)
        with mock.patch.object(SessionStore, "save", fail_admin):
            response = self._post("/auth/school-admin",
                {"organizationId": ORG, "programId": PROGRAM}, token)
        self.assertEqual(response.status_code, 503)
        self.mocks[9].assert_called_once_with(self.state)
        self.assertNotIn("schoolAdmin", response.content.decode())

    def test_feature_default_off_and_wrong_method_are_unavailable(self):
        """The new namespace has no effect until explicitly enabled."""
        self._login()
        with override_settings(SCHOOL_ADMIN_ENABLED=False):
            self.assertEqual(self._post("/auth/school-admin",
                {"organizationId": ORG, "programId": PROGRAM}, self._csrf()).status_code, 404)
            self.assertEqual(self._post(ROUTE, {"action": "status"}, self._csrf()).status_code, 404)
        self.assertEqual(self.client.get(ROUTE, secure=True).status_code, 405)

    def test_duplicate_and_oversized_or_nonstandard_json_rejected(self):
        """Fail closed on ambiguous body parsing before any trusted operation."""
        token = self._activate()
        for body in ('{"action":"status","action":"create"}',
                     '{"action":NaN}', '{"action":"status","extra":"' + "x" * school_admin.MAX_BODY + '"}'):
            response = self.client.post(ROUTE, body, content_type="application/json",
                secure=True, HTTP_ORIGIN=ORIGIN, HTTP_X_CSRFTOKEN=token)
            self.assertEqual(response.status_code, 400)
        self.mocks[10].assert_not_called()


class SchoolAdminContractTests(unittest.TestCase):
    """Validate malformed requests and the existing SQL110 attestation contract."""

    def test_database_failure_log_contains_only_phase_and_sqlstate(self):
        """Log a sanitized failure without returning original driver diagnostics."""
        import psycopg
        with override_settings(SCHOOL_ADMIN_DSN="postgresql://unreachable"), \
                mock.patch.object(school_admin.psycopg, "connect",
                                  side_effect=psycopg.OperationalError("private driver text")), \
                self.assertLogs(school_admin.__name__, level="WARNING") as logs:
            with self.assertRaises(school_admin.AdminUnavailable):
                with school_admin._database():
                    self.fail("unreachable")
        self.assertIn("phase=connect sqlstate=none", logs.output[0])
        self.assertNotIn("private driver text", "\n".join(logs.output))

    def test_malformed_actions_and_boolean_positions_are_not_coerced(self):
        """Malformed containers cannot raise uncaught errors or become valid actions."""
        for action in (None, [], {}, 1, True):
            with self.subTest(action=action), self.assertRaises(school_admin.AdminInputError):
                school_admin.validate_request({"action": action})
        item = {"action": "reorder", "courseKey": "math", "occurrenceKey": "one",
                "explanation": "A real explanation", "segmentKey": "term1", "position": True}
        with self.assertRaises(school_admin.AdminInputError):
            school_admin.validate_request({"action": "create", "editionId": EDITION,
                "operationId": OPERATION, "changes": [item]})

    def test_invalid_unicode_nul_and_whitespace_keys_are_denied(self):
        """Invalid UTF-8/NUL cannot escape JSON validation into the SQL proof."""
        for value in (chr(0xd800) + "abcdefgh", "abcdefgh" + chr(0) + "more"):
            with self.subTest(value=repr(value)), self.assertRaises(school_admin.AdminInputError):
                school_admin.validate_request({"action": "publish", "overlayId": RESULT,
                    "sourceSha256": "a" * 64, "evidenceRef": value})
        item = {"action": "omit", "courseKey": " math ", "occurrenceKey": "one",
                "explanation": "A real explanation"}
        with self.assertRaises(school_admin.AdminInputError):
            school_admin.validate_request({"action": "create", "editionId": EDITION,
                "operationId": OPERATION, "changes": [item]})

    def test_retry_nonce_and_hmac_bind_exact_actor_scope_and_body(self):
        """A changed request cannot borrow a valid proof's nonce and scope signature."""
        key = bytes.fromhex("11" * 32)
        action = school_admin.validate_request({"action": "create", "editionId": EDITION,
            "operationId": OPERATION, "changes": []})
        with mock.patch.object(school_admin.time, "time", return_value=1700000000):
            payload, proof = school_admin._operation(action, 42, ORG, PROGRAM, key)
            _, foreign = school_admin._operation(action, 43, ORG, PROGRAM, key)
        self.assertEqual(proof.split(":")[:3],
            ["v1", "1700000000", OPERATION.replace("-", "")])
        self.assertNotEqual(proof, foreign)
        self.assertEqual(payload, {"editionId": EDITION, "changesText": "[]"})

    def test_actual_nullable_edition_effective_date_is_projected(self):
        """SQL109 permits an unspecified DATE; SQL110 status legitimately returns null."""
        value = {"activeAdoption": {"adoptionId": RESULT, "editionId": EDITION,
                 "overlayId": None, "effectiveFrom": None}, "overlays": []}
        self.assertEqual(school_admin._status(value), value)

    def test_response_projection_rejects_unexpected_sensitive_fields(self):
        """Even a trusted SQL response cannot disclose an extra internal field."""
        with self.assertRaises(school_admin.AdminInputError):
            school_admin._status({"activeAdoption": None, "overlays": [],
                                  "session_sha256": "private"})
        self.assertEqual(school_admin._status({"activeAdoption": None, "overlays": []}),
                         {"activeAdoption": None, "overlays": []})


if __name__ == "__main__":
    unittest.main(verbosity=2)
