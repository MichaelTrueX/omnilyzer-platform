"""File: services/identity/tests/test_family_classroom.py
Purpose: Exercise the genuine Django dispatcher, middleware, paired session,
    fixed Native transport and exact family classroom login return.
Related: identity_bff/{family_classroom,formative,views}.py,
    config/{settings,urls}.py, test_formative_reveals.py.
All identities and projections are synthetic; no real account or database.
"""
import hashlib
import json
import io
import os
import subprocess
import sys
import time
from unittest import mock

from cryptography.fernet import Fernet

# Section: Isolated server configuration identical to existing BFF tests.
os.environ.setdefault("DJANGO_SETTINGS_MODULE", "config.settings")
os.environ.setdefault("DJANGO_SECRET_KEY", "testonly_" + "x" * 60)
os.environ.setdefault("TOKEN_FERNET_KEY", Fernet.generate_key().decode())
os.environ.setdefault("PRODUCT_ORIGIN", "https://app.sumlaude.com")
os.environ.setdefault("OIDC_ISSUER", "https://login.omnilyzer.ai/realms/main")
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
from django.test import Client, SimpleTestCase, override_settings
from identity_bff import formative, issuer, oidc

APP = "https://app.sumlaude.com"
PUBLIC = "https://sumlaude.com"
FAMILY = "/family-classroom/"
CHILDREN = "/api/valoria/family/children"
PROGRESS = CHILDREN + "/123/progress"
OFFERINGS = "/api/valoria/instructor/offerings"
UUID = "11111111-1111-4111-8111-111111111111"
SUMMARY = OFFERINGS + "/" + UUID + "/native-summary"
CHILD_CALENDAR = CHILDREN + "/123/calendar"
INSTRUCTOR_CALENDAR = OFFERINGS + "/" + UUID + "/calendar"
COOKIE = "c" * 64
DIGEST = hashlib.sha256(COOKIE.encode("ascii")).hexdigest()
ITEM = {
    "offeringId": UUID, "offeringName": "Synthetic offering",
    "cohortName": "Synthetic cohort", "programmeName": "Synthetic programme",
    "courseName": "Synthetic course",
}
REAL_FORWARD = formative._forward_native_get
_REAL_POST_FORWARD = formative._forward_native
PAYLOADS = {
    CHILDREN: {"children": [{"childUserId": 123}]},
    # Native and UI own the evolving progress and summary projection schema.
    PROGRESS: {"childUserId": 123, "programmes": []},
    OFFERINGS: {"offerings": [ITEM]},
    SUMMARY: {"learners": 1, "officialGrades": False},
    CHILD_CALENDAR: {"childUserId": 123, "calendars": []},
    INSTRUCTOR_CALENDAR: {"offeringId": UUID, "calendars": []},
}


@override_settings(
    SESSION_ENGINE="django.contrib.sessions.backends.cache",
    CACHES={"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}},
    REQUIRE_GTM_ADULT_CHOICE=True, GUARDIAN_EMAIL_ENABLED=False,
    CANONICAL_AUTH_ENABLED=True, FAMILY_CLASSROOM_BFF_ENABLED=True,
    ALLOWED_HOSTS=["app.sumlaude.com", "sumlaude.com"],
)
class FamilyReadTests(SimpleTestCase):
    """Exercise every exact route with a trusted session and transport mock."""

    def setUp(self):
        self.client = Client(enforce_csrf_checks=True, HTTP_HOST="app.sumlaude.com")
        patch = mock.patch.object(formative, "_forward_native_get")
        self.native = patch.start()
        self.addCleanup(patch.stop)
        self.native.side_effect = lambda path, cookie: (
            200, PAYLOADS[path], "application/json")

    def authenticate(self, *, age="adult", origin=APP, **overrides):
        """Create a synthetic server-held identity bound to one opaque cookie."""
        session = self.client.session
        now = int(time.time())
        session.update({
            "principal": {"issuer": settings.OIDC_ISSUER, "sub": "synthetic-adult"},
            "sealed_tokens": "synthetic-sealed",
            "absolute_deadline": now + 300, "last_seen": now,
            "age_choice": age, "session_origin": origin, "s03_digest": DIGEST,
        })
        session.update(overrides)
        session.save()
        self.client.cookies["__Host-sumlaude_session"] = COOKIE

    def get(self, path, **headers):
        """Use the genuine exact-origin middleware and HTTPS app request."""
        return self.client.get(path, secure=True, **headers)

    def assert_private(self, response):
        """Require the existing non-cacheable, non-cross-origin JSON boundary."""
        self.assertIn("private", response["Cache-Control"])
        self.assertIn("no-store", response["Cache-Control"])
        self.assertIn("Cookie", response["Vary"])
        self.assertEqual(response["X-Content-Type-Options"], "nosniff")
        self.assertEqual(response["Cross-Origin-Resource-Policy"], "same-origin")
        self.assertEqual(response["Content-Type"], "application/json")
        self.assertNotIn("__Host-sumlaude_session", response.cookies)

    def deny_all(self, status):
        """None of the six paths should reach Native on a failed admission."""
        for path in PAYLOADS:
            with self.subTest(path=path):
                response = self.get(path)
                self.assertEqual(response.status_code, status)
                self.assert_private(response)
        self.native.assert_not_called()

    def test_six_authenticated_exact_reads(self):
        """The only forwarded claim is a validated path and the paired cookie."""
        self.authenticate()
        for path, payload in PAYLOADS.items():
            with self.subTest(path=path):
                result = self.get(path, HTTP_AUTHORIZATION="Bearer forged",
                                  HTTP_X_CSRF_TOKEN="forged", HTTP_ORIGIN="https://attacker.invalid")
                self.assertEqual(result.status_code, 200)
                self.assertEqual(result.json(), payload)
                self.assert_private(result)
                self.native.assert_called_with(path, COOKIE)
        self.assertEqual(self.native.call_count, len(PAYLOADS))

    def test_assignment_history_disabled_by_default(self):
        """Neither new exact endpoint reaches Native before qualification."""
        self.authenticate()
        for path in (CHILDREN + "/123/assignments", OFFERINGS + "/" + UUID + "/assignments"):
            result = self.get(path)
            self.assertEqual(result.status_code, 404)
            self.assertEqual(result.json(), {"code": "SUM_ASSIGNMENT_HISTORY_DISABLED"})
            self.assert_private(result)
        self.native.assert_not_called()

    @override_settings(FAMILY_ASSIGNMENT_HISTORY_BFF_ENABLED=True,
                       FAMILY_ASSIGNMENT_CREATE_BFF_ENABLED=False,
                       FAMILY_ASSIGNMENT_CANCEL_BFF_ENABLED=False)
    def test_assignment_history_private_read_only_contract(self):
        """Both scopes are exact, non-cacheable and cannot grant write capability."""
        self.authenticate()
        for path, scope in (
            (CHILDREN + "/123/assignments", {"kind": "guardian", "childUserId": 123}),
            (OFFERINGS + "/" + UUID + "/assignments", {"kind": "instructor", "offeringId": UUID}),
        ):
            row = {"assignmentId": UUID, "authorityId": UUID, "learnerUserId": 123,
                   "courseLabel": "Synthetic course", "lessonId": "square-root-function",
                   "lessonTitle": "Square root function", "dueOn": "2027-01-04",
                   "status": "active", "canCancel": False}
            payload = {"scope": scope, "source": "native-noncredit-formative-assignment",
                       "officialGrades": False, "options": [], "assignments": [row]}
            self.native.side_effect = None
            self.native.return_value = (200, payload, "application/json")
            result = self.get(path)
            self.assertEqual(result.status_code, 200)
            self.assertEqual(result.json(), payload)
            self.assert_private(result)
            self.native.assert_called_with(path, COOKIE)
            self.native.reset_mock()
            for bad in ({**payload, "options": [row]},
                        {**payload, "scope": {"kind": "guardian", "childUserId": 456}},
                        {**payload, "assignments": [{**row, "canCancel": True}]},
                        {**payload, "assignments": [{**row, "privateSource": UUID}]},
                        {**payload, "assignments": [{**row, "dueOn": "2027-02-30"}]},
                        {**payload, "assignments": [row, row]}):
                self.native.return_value = (200, bad, "application/json")
                self.assertEqual(self.get(path).status_code, 503)
            self.native.reset_mock()
            self.assertEqual(self.get(path + "?other=1").status_code, 400)
            self.native.assert_not_called()
            self.assertIn(self.client.post(path, secure=True).status_code, (403, 405))
            self.native.assert_not_called()

    @override_settings(FAMILY_ASSIGNMENT_HISTORY_BFF_ENABLED=True,
                       FAMILY_ASSIGNMENT_CREATE_BFF_ENABLED=True,
                       FAMILY_ASSIGNMENT_CANCEL_BFF_ENABLED=True)
    def test_assignment_history_independently_gated_write_projection(self):
        """Both exact GETs retain the same shape and strict Native boundaries."""
        self.authenticate()
        self.native.side_effect = None
        for path, scope in (
            (CHILDREN + "/123/assignments", {"kind": "guardian", "childUserId": 123}),
            (OFFERINGS + "/" + UUID + "/assignments", {"kind": "instructor", "offeringId": UUID}),
        ):
            common = {"authorityId": UUID, "learnerUserId": 123,
                      "courseLabel": "Synthetic course", "lessonId": "square-root-function",
                      "lessonTitle": "Square root function"}
            option = {**common, "eligibleDates": ["2028-02-29", "2028-03-01"]}
            row = {**common, "assignmentId": UUID, "dueOn": "2028-02-29",
                   "status": "active", "canCancel": True}
            payload = {"scope": scope, "source": "native-noncredit-formative-assignment",
                       "officialGrades": False, "options": [option], "assignments": [row]}
            self.native.return_value = (200, payload, "application/json")
            result = self.get(path)
            self.assertEqual(result.status_code, 200)
            self.assertEqual(result.json(), payload)
            self.assert_private(result)
            for flag in ("FAMILY_ASSIGNMENT_CREATE_BFF_ENABLED", "FAMILY_ASSIGNMENT_CANCEL_BFF_ENABLED"):
                with override_settings(**{flag: False}):
                    self.assertEqual(self.get(path).status_code, 503)
            with override_settings(FAMILY_ASSIGNMENT_CREATE_BFF_ENABLED=False):
                unchanged = {**payload, "options": []}
                self.native.return_value = (200, unchanged, "application/json")
                self.assertEqual(self.get(path).json(), unchanged)
            with override_settings(FAMILY_ASSIGNMENT_CANCEL_BFF_ENABLED=False):
                unchanged = {**payload, "assignments": [{**row, "canCancel": False}]}
                self.native.return_value = (200, unchanged, "application/json")
                self.assertEqual(self.get(path).json(), unchanged)
            wrong_scope = ({"kind": "guardian", "childUserId": 456} if scope["kind"] == "guardian"
                           else {"kind": "instructor", "offeringId": "66666666-6666-4666-8666-666666666666"})
            invalid = [
                {**payload, "scope": wrong_scope},
                {**payload, "officialGrades": True},
                {**payload, "options": [option, option]},
                {**payload, "options": [option]*101},
                {**payload, "options": [{**option, "extra": "synthetic"}]},
                {**payload, "options": [{**option, "authorityId": False}]},
                {**payload, "options": [{**option, "courseLabel": " padded "}]},
                {**payload, "options": [{**option, "courseLabel": "Other course"}]},
                {**payload, "options": [{**option, "lessonId": "synthetic-lesson"}]},
                {**payload, "options": [{**option, "lessonTitle": "Unbound title"}]},
                {**payload, "options": [{**option, "learnerUserId": True}]},
                {**payload, "options": [{**option, "learnerUserId": 456}]},
                {**payload, "options": [{**option, "eligibleDates": []}]},
                {**payload, "options": [{**option, "eligibleDates": ["2027-02-29"]}]},
                {**payload, "options": [{**option, "eligibleDates": ["2028-2-29"]}]},
                {**payload, "options": [{**option, "eligibleDates": ["20280229"]}]},
                {**payload, "options": [{**option, "eligibleDates": ["2028-02-29", "2028-02-29"]}]},
                {**payload, "options": [{**option, "eligibleDates": ["2028-03-01", "2028-02-29"]}]},
                {**payload, "options": [{**option, "eligibleDates": ["2028-02-29"]*41}]},
                {**payload, "assignments": [{**row, "canCancel": 1}]},
                {**payload, "assignments": [{**row, "status": "cancelled"}]},
            ]
            for bad in invalid:
                self.native.return_value = (200, bad, "application/json")
                result = self.get(path)
                self.assertEqual(result.status_code, 503)
                self.assertEqual(result.json(), {"error": "classroom unavailable"})
                self.assert_private(result)
            cancelled = {**payload, "assignments": [{**row, "status": "cancelled", "canCancel": False}]}
            self.native.return_value = (200, cancelled, "application/json")
            self.assertEqual(self.get(path).json(), cancelled)

    def test_anonymous_product_only_identity_only_and_swapped_cookie(self):
        """Neither cookie alone nor unrelated paired credentials authorizes a read."""
        self.deny_all(401)
        self.client.cookies["__Host-sumlaude_session"] = COOKIE
        self.deny_all(401)
        self.authenticate()
        del self.client.cookies["__Host-sumlaude_session"]
        self.deny_all(401)
        self.client.cookies["__Host-sumlaude_session"] = "a" * 64
        self.deny_all(401)

    def test_stale_idle_and_absolute_session(self):
        """Expired identities cannot disclose family or offering projections."""
        self.authenticate(absolute_deadline=int(time.time()) - 1)
        self.deny_all(401)
        self.authenticate(last_seen=int(time.time()) - settings.IDENTITY_IDLE_SECONDS - 1)
        self.deny_all(401)

    def test_pending_and_guardian_child_age_states(self):
        """Even a guardian-consented child session never reaches adult reads."""
        self.authenticate(age="pending")
        self.deny_all(401)
        with override_settings(GUARDIAN_EMAIL_ENABLED=True):
            self.authenticate(age="guardian")
            self.deny_all(401)

    @override_settings(FAMILY_CLASSROOM_BFF_ENABLED=False)
    def test_disabled_flag_even_for_active_adult(self):
        """OFF is the explicit release default; no Native request occurs."""
        self.authenticate()
        self.deny_all(404)

    def test_canonical_and_wrong_origin_denied(self):
        """No sibling public host can use the adult classroom bridge."""
        self.authenticate(origin=PUBLIC)
        for path in PAYLOADS:
            response = self.get(path, HTTP_HOST="sumlaude.com")
            self.assertEqual(response.status_code, 404)
            self.assert_private(response)
        self.authenticate()
        for host in ("app.sumlaude.com:443", "unapproved.example"):
            self.assertEqual(self.get(CHILDREN, HTTP_HOST=host).status_code, 400)
        self.native.assert_not_called()

    def test_reject_query_methods_and_noncanonical_ids(self):
        """No mutation, arbitrary selector/query, alternate path or HEAD."""
        self.authenticate()
        csrf = self.get("/auth/csrf").json()["csrf_token"]
        for path in PAYLOADS:
            with self.subTest(path=path):
                queried = self.get(path + "?childUserId=123")
                self.assertEqual(queried.status_code, 400)
                self.assert_private(queried)
                for response in (
                    self.client.head(path, secure=True),
                    self.client.options(path, secure=True),
                    self.client.post(path, secure=True, HTTP_ORIGIN=APP,
                                     HTTP_X_CSRFTOKEN=csrf),
                ):
                    self.assertEqual(response.status_code, 405)
                    self.assertEqual(response["Allow"], "GET")
                    self.assert_private(response)
        for path in (
            CHILDREN + "/0/progress",
            CHILDREN + "/01/progress",
            CHILDREN + "/2147483648/progress",
            CHILDREN + "/10000000000/progress",
            CHILDREN + "/-1/progress",
            CHILDREN + "/1/progress/",
            OFFERINGS + "/unknown/native-summary",
            OFFERINGS + "/" + UUID + "/native-summary/",
            OFFERINGS + "/" + UUID + "/roster",
            CHILDREN + "/123",
            CHILDREN + "/0/calendar",
            CHILDREN + "/01/calendar",
            CHILDREN + "/2147483648/calendar",
            CHILDREN + "/123/calendar/",
            OFFERINGS + "/unknown/calendar",
            OFFERINGS + "/" + UUID + "/calendar/",
        ):
            self.assertEqual(self.get(path).status_code, 404, path)
        self.native.assert_not_called()

    def test_offering_list_exact_contract_and_empty(self):
        """Return an empty list or the exact five-field bounded unique labels."""
        self.authenticate()
        self.native.side_effect = None
        self.native.return_value = (200, {"offerings": []}, "application/json")
        self.assertEqual(self.get(OFFERINGS).json(), {"offerings": []})
        for bad in (
            {"offerings": [dict(ITEM, learnerEmail="synthetic@example.invalid")]},
            {"offerings": [dict(ITEM, offeringId="invalid")]},
            {"offerings": [dict(ITEM, offeringName="")]},
            {"offerings": [dict(ITEM, courseName="x"*201)]},
            {"offerings": [dict(ITEM, cohortName=42)]},
            {"offerings": [ITEM, ITEM]},
            {"offerings": [ITEM]*101},
            {"offerings": [], "secret": "not allowed"},
        ):
            with self.subTest(payload=bad):
                self.native.return_value = (200, bad, "application/json")
                response = self.get(OFFERINGS)
                self.assertEqual(response.status_code, 503)
                self.assert_private(response)
                self.assertEqual(response.json(), {"error": "classroom unavailable"})

    def test_native_denial_errors_and_object_boundary(self):
        """Do not reflect untrusted error messages, non-JSON or non-object JSON."""
        self.authenticate()
        self.native.side_effect = None
        for status in (400, 401, 403, 404, 409, 422):
            self.native.return_value = (
                status, {"error": "unreviewed upstream internals"}, "application/json")
            response = self.get(PROGRESS)
            self.assertEqual(response.status_code, status)
            self.assert_private(response)
            self.assertEqual(response.json(), {"error": "classroom unavailable"})
        for result in (None, (302, {}, "application/json"), (200, {}, "text/html"),
                       (200, [], "application/json"),
                       (200, {"amount": float("nan")}, "application/json")):
            self.native.return_value = result
            response = self.get(SUMMARY)
            self.assertEqual(response.status_code, 503)
            self.assert_private(response)

    def test_transport_is_fixed_cookie_only_bounded_json(self):
        """Exercise the real shared Native fixed-loopback transport, not a proxy."""
        self.authenticate()
        self.native.side_effect = REAL_FORWARD
        # Fake the HTTP connection itself, preserving the shared transport's
        # genuine destination, header, response media and byte-limit logic.
        with mock.patch.object(formative.http.client, "HTTPConnection") as connection_class:
            connection = connection_class.return_value
            upstream = connection.getresponse.return_value
            upstream.status = 200
            upstream.getheader.return_value = "application/json; charset=utf-8"
            body = json.dumps(PAYLOADS[CHILDREN]).encode()
            upstream.read.side_effect = io.BytesIO(body).read
            response = self.get(CHILDREN, HTTP_AUTHORIZATION="Bearer forged",
                                HTTP_X_CSRF_TOKEN="forged",
                                HTTP_X_FORWARDED_HOST="attacker.invalid")
            self.assertEqual(response.status_code, 200)
            self.assert_private(response)
            connection_class.assert_called_once_with("127.0.0.1", 18741, timeout=6)
            connection.request.assert_called_once_with("GET", CHILDREN, headers={
                "Host": "app.sumlaude.com", "X-Forwarded-Proto": "https",
                "Cookie": "__Host-sumlaude_session=" + COOKIE,
                "Accept": "application/json",
            })
            upstream.read.assert_called_once_with(formative._RESPONSE_LIMIT + 1)
            connection.close.assert_called_once()
            upstream.read.side_effect = io.BytesIO(
                b"x" * (formative._RESPONSE_LIMIT + 1)).read
            oversized = self.get(CHILDREN)
            self.assertEqual(oversized.status_code, 503)
            self.assert_private(oversized)



@override_settings(
    SESSION_ENGINE="django.contrib.sessions.backends.cache",
    CACHES={"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}},
    REQUIRE_GTM_ADULT_CHOICE=True, GUARDIAN_EMAIL_ENABLED=False,
    CANONICAL_AUTH_ENABLED=True, FAMILY_CLASSROOM_BFF_ENABLED=True,
    ALLOWED_HOSTS=["app.sumlaude.com", "sumlaude.com"],
)
class FamilyLoginTests(SimpleTestCase):
    """Verify the fixed app return over both existing OIDC callback outcomes."""

    def setUp(self):
        self.client = Client(enforce_csrf_checks=True, HTTP_HOST="app.sumlaude.com")
        tokens = {"access_token": "opaque-access", "id_token": "signed-id",
                  "refresh_token": "opaque-refresh", "expires_in": 300}
        principal = {"issuer": settings.OIDC_ISSUER, "sub": "synthetic-adult"}
        patches = (
            mock.patch.object(oidc, "authorize", return_value="https://login.omnilyzer.ai/auth"),
            mock.patch.object(oidc, "exchange", return_value=tokens),
            mock.patch.object(oidc, "verify_id", return_value=principal),
            mock.patch.object(oidc, "refresh", return_value=tokens),
            mock.patch.object(issuer, "issue", return_value=(COOKIE, DIGEST)),
            mock.patch.object(issuer, "revoke", return_value=True),
        )
        self.mocks = [patch.start() for patch in patches]
        for patch in reversed(patches):
            self.addCleanup(patch.stop)

    def begin(self, target="/auth/login", *, host="app.sumlaude.com"):
        """Begin the real signed login transaction and recover its state."""
        self.assertEqual(self.client.get(target, secure=True, HTTP_HOST=host).status_code, 302)
        return self.client.session["transaction"]["state"]

    def finish(self, state, *, host="app.sumlaude.com"):
        """Complete the synthetic OIDC callback without external activity."""
        return self.client.get("/auth/callback?state=" + state + "&code=synthetic",
                               secure=True, HTTP_HOST=host)

    def test_family_pending_then_adult(self):
        """Return to exact family app before age selection; retain CSRF admission."""
        state = self.begin("/auth/login?next=" + FAMILY)
        callback = self.finish(state)
        self.assertEqual(callback["Location"], FAMILY)
        self.assertNotIn("s03_digest", self.client.session)
        self.assertEqual(self.mocks[4].call_count, 0)
        self.assertEqual(self.client.get(CHILDREN, secure=True).status_code, 401)
        csrf = self.client.get("/auth/csrf", secure=True).json()["csrf_token"]
        result = self.client.post("/auth/age-choice", secure=True,
            content_type="application/json", data=json.dumps({"ageBand": "adult"}),
            HTTP_ORIGIN=APP, HTTP_X_CSRFTOKEN=csrf)
        self.assertEqual(result.json()["productAuthorized"], "check-S03")
        self.assertTrue(result.json()["csrfResetRequired"])
        with mock.patch.object(formative, "_forward_native_get",
                               return_value=(200, {"children": []}, "application/json")):
            self.assertEqual(self.client.get(CHILDREN, secure=True).status_code, 200)

    @override_settings(REQUIRE_GTM_ADULT_CHOICE=False)
    def test_family_immediate_callback(self):
        """Existing immediate admission also returns only to the fixed app path."""
        callback = self.finish(self.begin("/auth/login?next=" + FAMILY))
        self.assertEqual(callback["Location"], FAMILY)
        self.assertEqual(callback.cookies["__Host-sumlaude_session"].value, COOKIE)

    def test_wrong_or_missing_next_preserves_app_default(self):
        """No arbitrary, duplicate, external or almost-equal return targets."""
        for target in ("/auth/login", "/auth/login?next=/family-classroom",
                       "/auth/login?next=//attacker.invalid/",
                       "/auth/login?next=/family-classroom/%3Fanything",
                       "/auth/login?next=/family-classroom/&next=/family-classroom/"):
            with self.subTest(target=target):
                self.assertEqual(self.finish(self.begin(target))["Location"],
                                 "/professional/gtm-001")

    @override_settings(REQUIRE_GTM_ADULT_CHOICE=False)
    def test_default_immediate_app_return(self):
        """The old default immediate app return remains /start."""
        self.assertEqual(self.finish(self.begin())["Location"], "/start")

    def test_disabled_flag_and_revoked_flag_during_login(self):
        """A flag disabled before callback cannot unlock the family return."""
        with override_settings(FAMILY_CLASSROOM_BFF_ENABLED=False):
            self.assertEqual(self.finish(self.begin("/auth/login?next=" + FAMILY))["Location"],
                             "/professional/gtm-001")
        state = self.begin("/auth/login?next=" + FAMILY)
        with override_settings(FAMILY_CLASSROOM_BFF_ENABLED=False):
            self.assertEqual(self.finish(state)["Location"], "/professional/gtm-001")

    def test_canonical_paths_unchanged_and_cross_host_callback_denied(self):
        """Public login cannot choose family; approved public lessons still work."""
        host = "sumlaude.com"
        for requested, expected in (
            (FAMILY, "/learn/"),
            ("/learn/math/square-root-function/", "/learn/math/square-root-function/"),
            ("/learn/science/why-earth-supports-life/", "/learn/science/why-earth-supports-life/"),
        ):
            state = self.begin("/auth/login?next=" + requested, host=host)
            self.assertEqual(self.finish(state, host=host)["Location"], expected)
        state = self.begin("/auth/login?next=" + FAMILY)
        before = self.mocks[1].call_count
        self.assertEqual(self.finish(state, host=host).status_code, 400)
        self.assertEqual(self.mocks[1].call_count, before)


class FamilyReleaseFlagTests(SimpleTestCase):
    """Check fail-closed process startup configuration independent of overrides."""

    def test_default_off_explicit_on_and_invalid_fail_closed(self):
        env = os.environ.copy()
        env.pop("SUMLAUDE_FAMILY_CLASSROOM_BFF_ENABLED", None)
        script = "from config.settings import FAMILY_CLASSROOM_BFF_ENABLED as f; print(f)"
        for value, expected in ((None, "False"), ("0", "False"), ("1", "True")):
            if value is not None:
                env["SUMLAUDE_FAMILY_CLASSROOM_BFF_ENABLED"] = value
            result = subprocess.run([sys.executable, "-c", script], env=env,
                                    capture_output=True, text=True, check=True)
            self.assertEqual(result.stdout.strip(), expected)
        env["SUMLAUDE_FAMILY_CLASSROOM_BFF_ENABLED"] = "true"
        result = subprocess.run([sys.executable, "-c", script], env=env,
                                capture_output=True, text=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("invalid family classroom release flag", result.stderr)


class _AssignmentWriteFixture:
    """Shared synthetic middleware harness for exactly the two assignment writes."""

    def setUp(self):
        self.assertTrue(settings.CSRF_USE_SESSIONS)
        self.client = Client(enforce_csrf_checks=True, HTTP_HOST="app.sumlaude.com")
        patch = mock.patch.object(formative, "_forward_native", return_value=(200, self.RECEIPT))
        self.native = patch.start()
        self.addCleanup(patch.stop)

    def authenticate(self, client=None, *, age="adult", origin=APP, **overrides):
        """An isolated synthetic active, paired identity with its own CSRF."""
        c = client or self.client
        session = c.session
        now = int(time.time())
        session.update({
            "principal": {"issuer": settings.OIDC_ISSUER, "sub": "synthetic-adult"},
            "sealed_tokens": "synthetic-sealed",
            "absolute_deadline": now + 300, "last_seen": now,
            "age_choice": age, "session_origin": origin, "s03_digest": DIGEST,
        })
        session.update(overrides)
        session.save()
        c.cookies["__Host-sumlaude_session"] = COOKIE

    def csrf(self, client=None, *, host="app.sumlaude.com"):
        """Fetch the real masked Django session-bound token."""
        return (client or self.client).get("/auth/csrf", secure=True,
            HTTP_HOST=host).json()["csrf_token"]

    def post(self, path=None, token=None, body=None, *, content_type="application/json",
             origin=APP, host="app.sumlaude.com", **extra):
        """Send a real middleware request; omit CSRF deliberately when absent."""
        headers = {"HTTP_HOST": host, "HTTP_ORIGIN": origin, **extra}
        if token is not None:
            headers["HTTP_X_CSRFTOKEN"] = token
        if body is None:
            body = json.dumps(self.COMMAND)
        return self.client.post(path or self.CHILD_WRITE, body,
                                content_type=content_type, secure=True, **headers)

    def assert_private(self, response):
        """All handled responses must remain private and cookie-pair agnostic."""
        self.assertIn("private", response["Cache-Control"])
        self.assertIn("no-store", response["Cache-Control"])
        self.assertIn("Cookie", response["Vary"])
        self.assertEqual(response["X-Content-Type-Options"], "nosniff")
        self.assertEqual(response["Cross-Origin-Resource-Policy"], "same-origin")
        self.assertEqual(response["Content-Type"], "application/json")
        self.assertNotIn("__Host-sumlaude_session", response.cookies)

@override_settings(
    SESSION_ENGINE="django.contrib.sessions.backends.cache",
    CACHES={"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}},
    REQUIRE_GTM_ADULT_CHOICE=True, GUARDIAN_EMAIL_ENABLED=False,
    CANONICAL_AUTH_ENABLED=True, FAMILY_CLASSROOM_BFF_ENABLED=True,
    FAMILY_ASSIGNMENT_HISTORY_BFF_ENABLED=True, FAMILY_ASSIGNMENT_CANCEL_BFF_ENABLED=True,
    FAMILY_ASSIGNMENT_CREATE_BFF_ENABLED=False,
    ALLOWED_HOSTS=["app.sumlaude.com", "sumlaude.com"],
)
class AssignmentCancelTests(_AssignmentWriteFixture, SimpleTestCase):
    """Exercise exact cancellation paths through real origin and CSRF middleware.

    Native and the real persistence behavior are independently qualified; the
    HTTP transport is mocked except in its separately scoped fixed-hop test.
    """

    CHILD_CANCEL = CHILDREN + "/123/assignments/cancel"
    OFFERING_CANCEL = OFFERINGS + "/" + UUID + "/assignments/cancel"
    CHILD_WRITE = CHILD_CANCEL
    OPERATION = "22222222-2222-4222-a222-222222222222"
    COMMAND = {"kind": "cancel", "assignmentId": UUID, "operationId": OPERATION}
    RECEIPT = {"assignmentId": UUID, "status": "cancelled"}

    def test_both_exact_scopes_forward_only_validated_command(self):
        """No browser header or actor claim may select the Native principal."""
        self.authenticate()
        token = self.csrf()
        for path in (self.CHILD_CANCEL, self.OFFERING_CANCEL):
            with self.subTest(path=path):
                result = self.post(path, token, HTTP_AUTHORIZATION="Bearer synthetic",
                                   HTTP_X_CSRF_TOKEN="untrusted")
                self.assertEqual(result.status_code, 200)
                self.assertEqual(result.json(), self.RECEIPT)
                self.assert_private(result)
                self.native.assert_called_once_with(
                    path, json.dumps(self.COMMAND, separators=(",", ":")).encode("ascii"),
                    COOKIE, token, strict_json=True)
                self.native.reset_mock()

    def test_independent_release_flags_boolean_default(self):
        """No one flag can accidentally open writes without all three gates."""
        self.authenticate()
        token = self.csrf()
        for flag in ("FAMILY_CLASSROOM_BFF_ENABLED", "FAMILY_ASSIGNMENT_HISTORY_BFF_ENABLED",
                     "FAMILY_ASSIGNMENT_CANCEL_BFF_ENABLED"):
            with override_settings(**{flag: False}):
                for path in (self.CHILD_CANCEL, self.OFFERING_CANCEL):
                    result = self.post(path, token)
                    self.assertEqual(result.status_code, 404)
                    self.assert_private(result)
        self.native.assert_not_called()

    def test_assignment_cancel_release_environment_config(self):
        """Only the literal configured values 0 and 1 may change the gate."""
        env = os.environ.copy()
        env.pop("SUMLAUDE_ASSIGNMENT_CANCEL_BFF_ENABLED", None)
        script = "from config.settings import FAMILY_ASSIGNMENT_CANCEL_BFF_ENABLED as f; print(f)"
        for value, expected in ((None, "False"), ("0", "False"), ("1", "True")):
            if value is not None:
                env["SUMLAUDE_ASSIGNMENT_CANCEL_BFF_ENABLED"] = value
            result = subprocess.run([sys.executable, "-c", script], env=env,
                                    capture_output=True, text=True, check=True)
            self.assertEqual(result.stdout.strip(), expected)
        env["SUMLAUDE_ASSIGNMENT_CANCEL_BFF_ENABLED"] = "true"
        result = subprocess.run([sys.executable, "-c", script], env=env,
                                capture_output=True, text=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("invalid assignment cancellation release flag", result.stderr)

    def test_requires_paired_active_adult_session(self):
        """A CSRF token alone is not a session, age choice or Native cookie."""
        self.assertEqual(self.post(token=self.csrf()).status_code, 401)
        for overrides in (
            {"age": "pending"}, {"age": "guardian"},
            {"absolute_deadline": int(time.time()) - 1},
            {"last_seen": int(time.time()) - settings.IDENTITY_IDLE_SECONDS - 1},
        ):
            self.authenticate(**overrides)
            for path in (self.CHILD_CANCEL, self.OFFERING_CANCEL):
                result = self.post(path, self.csrf())
                self.assertEqual(result.status_code, 401)
                self.assert_private(result)
        self.authenticate()
        token = self.csrf()
        self.client.cookies["__Host-sumlaude_session"] = "d" * 64
        self.assertEqual(self.post(token=token).status_code, 401)
        del self.client.cookies["__Host-sumlaude_session"]
        self.assertEqual(self.post(token=token).status_code, 401)
        self.native.assert_not_called()

    def test_origin_and_django_session_csrf(self):
        """The correct Native header cannot substitute for Django's CSRF."""
        self.authenticate()
        token = self.csrf()
        self.assertNotIn("csrftoken", self.client.cookies)
        for invalid in (None, "wrong", "a"*64):
            self.assertEqual(self.post(token=invalid, HTTP_X_CSRF_TOKEN="f"*64).status_code, 403)
        other = Client(enforce_csrf_checks=True, HTTP_HOST="app.sumlaude.com")
        self.authenticate(other)
        self.assertEqual(self.post(token=self.csrf(other)).status_code, 403)
        for origin in (PUBLIC, "https://unapproved.example"):
            self.assertEqual(self.post(token=token, origin=origin).status_code, 403)
        self.authenticate(origin=PUBLIC)
        canonical_token = self.csrf(host="sumlaude.com")
        canonical = self.post(token=canonical_token, origin=PUBLIC, host="sumlaude.com")
        self.assertEqual(canonical.status_code, 404)
        self.assert_private(canonical)
        self.native.assert_not_called()

    def test_only_exact_post_and_no_query(self):
        """No broadened selector, path, method or query reaches Native."""
        self.authenticate()
        token = self.csrf()
        for path in (self.CHILD_CANCEL, self.OFFERING_CANCEL):
            for response in (self.client.get(path, secure=True),
                             self.client.head(path, secure=True),
                             self.client.options(path, secure=True),
                             self.client.delete(path, secure=True,
                                                HTTP_ORIGIN=APP, HTTP_X_CSRFTOKEN=token)):
                self.assertEqual(response.status_code, 405)
                self.assertEqual(response["Allow"], "POST")
                self.assert_private(response)
            queried = self.post(path + "?scope=other", token)
            self.assertEqual(queried.status_code, 400)
            self.assert_private(queried)
        for path in (
            self.CHILD_CANCEL + "/", self.OFFERING_CANCEL + "/",
            CHILDREN + "/0/assignments/cancel", CHILDREN + "/01/assignments/cancel",
            CHILDREN + "/2147483648/assignments/cancel",
            OFFERINGS + "/unknown/assignments/cancel",
            OFFERINGS + "/AAAAAAAA-AAAA-4AAA-8AAA-AAAAAAAAAAAA/assignments/cancel",
            CHILDREN + "/123/assignments/create",
        ):
            self.assertEqual(self.post(path, token).status_code, 404)
        self.native.assert_not_called()

    def test_strict_bounded_json_command(self):
        """Only cancellation kind, exact opaque IDs and no duplicate keys."""
        self.authenticate()
        token = self.csrf()
        bad = [
            b'not json', b'{}', b'[]', b'null', b'\xff',
            json.dumps({**self.COMMAND, "authorityId": UUID}),
            json.dumps({**self.COMMAND, "kind": "create"}),
            json.dumps({**self.COMMAND, "operationId": "22222222-2222-3222-a222-222222222222"}),
            json.dumps({**self.COMMAND, "operationId": "22222222-2222-4222-1222-222222222222"}),
            json.dumps({**self.COMMAND, "operationId": self.OPERATION.upper()}),
            json.dumps({**self.COMMAND, "assignmentId": "opaque"}),
            json.dumps({**self.COMMAND, "assignmentId": 42}),
            json.dumps({**self.COMMAND, "kind": None}),
            '{"kind":"cancel","kind":"cancel","assignmentId":"'+UUID+
                '","operationId":"'+self.OPERATION+'"}',
        ]
        for body in bad:
            with self.subTest(body=body):
                response = self.post(token=token, body=body)
                self.assertEqual(response.status_code, 400)
                self.assert_private(response)
        self.assertEqual(self.post(token=token, body="x"*1025).status_code, 413)
        self.assertEqual(self.post(token=token, content_type="text/plain").status_code, 415)
        self.native.assert_not_called()

    def test_native_denial_generic_and_exact_success_receipt(self):
        """Upstream identifiers and details must not escape failed validation."""
        self.authenticate()
        token = self.csrf()
        for status in (400, 401, 403, 404, 409, 422):
            self.native.return_value = (status, {"private": "synthetic detail"})
            response = self.post(token=token)
            self.assertEqual(response.status_code, status)
            self.assertEqual(response.json(), {"error": "classroom unavailable"})
            self.assert_private(response)
        for result in (
            None, (302, {}), (200, []),
            (200, {**self.RECEIPT, "authorityId": UUID}),
            (200, {**self.RECEIPT, "assignmentId": self.OPERATION}),
            (200, {**self.RECEIPT, "status": "active"}),
        ):
            self.native.return_value = result
            response = self.post(token=token)
            self.assertEqual(response.status_code, 503)
            self.assertEqual(response.json(), {"error": "classroom unavailable"})
            self.assert_private(response)

    def test_real_transport_fixed_native_csrf_challenge_and_strict_receipt(self):
        """Mock only network connections; run both actual transport operations."""
        self.authenticate()
        token = self.csrf()
        # Call the actual shared helper rather than the view's transport mock.
        self.native.side_effect = _REAL_POST_FORWARD
        with mock.patch.object(formative.http.client, "HTTPConnection") as maker:
            challenge, mutation = mock.Mock(), mock.Mock()
            maker.side_effect = [challenge, mutation]
            native_csrf = "e"*64
            for connection, payload in ((challenge, {"csrfToken": native_csrf}),
                                        (mutation, self.RECEIPT)):
                response = connection.getresponse.return_value
                response.status = 200
                response.getheader.return_value = "application/json; charset=utf-8"
                response.read.return_value = json.dumps(payload).encode()
            result = self.post(token=token, HTTP_X_CSRF_TOKEN="untrusted",
                               HTTP_AUTHORIZATION="Bearer untrusted")
            self.assertEqual(result.status_code, 200)
            self.assert_private(result)
            self.assertEqual(maker.call_args_list,
                [mock.call("127.0.0.1", 18741, timeout=6)]*2)
            challenge.request.assert_called_once_with("GET", "/api/auth/csrf", headers={
                "Host": "app.sumlaude.com", "X-Forwarded-Proto": "https",
                "Cookie": "__Host-sumlaude_session=" + COOKIE, "Accept": "application/json",
            })
            mutation.request.assert_called_once_with("POST", self.CHILD_CANCEL,
                body=json.dumps(self.COMMAND, separators=(",", ":")).encode("ascii"), headers={
                    "Host": "app.sumlaude.com", "X-Forwarded-Proto": "https",
                    "Accept": "application/json", "Content-Type": "application/json",
                    "Cookie": "__Host-sumlaude_session=" + COOKIE, "Origin": APP,
                    "Sec-Fetch-Site": "same-origin", "X-CSRF-Token": native_csrf,
                })
            for connection in (challenge, mutation):
                connection.getresponse.return_value.read.assert_called_once_with(
                    formative._RESPONSE_LIMIT + 1)
                connection.close.assert_called_once()

            upstream = mutation.getresponse.return_value
            # Duplicate member receipt and MIME lookalike both fail closed.
            for media, raw in (
                ("text/application/json-like", json.dumps(self.RECEIPT).encode()),
                ("application/json",
                 ('{"assignmentId":"'+UUID+'","status":"active","status":"cancelled"}').encode()),
            ):
                maker.side_effect = [challenge, mutation]
                upstream.getheader.return_value = media
                upstream.read.return_value = raw
                self.assertEqual(self.post(token=token).status_code, 503)


@override_settings(
    SESSION_ENGINE="django.contrib.sessions.backends.cache",
    CACHES={"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}},
    REQUIRE_GTM_ADULT_CHOICE=True, GUARDIAN_EMAIL_ENABLED=False,
    CANONICAL_AUTH_ENABLED=True, FAMILY_CLASSROOM_BFF_ENABLED=True,
    FAMILY_ASSIGNMENT_HISTORY_BFF_ENABLED=True, FAMILY_ASSIGNMENT_CREATE_BFF_ENABLED=True,
    FAMILY_ASSIGNMENT_CANCEL_BFF_ENABLED=False,
    ALLOWED_HOSTS=["app.sumlaude.com", "sumlaude.com"],
)
class AssignmentCreateTests(_AssignmentWriteFixture, SimpleTestCase):
    """Verify creation is independently gated and uses the existing secure transport."""

    CHILD_CREATE = CHILDREN + "/123/assignments/create"
    OFFERING_CREATE = OFFERINGS + "/" + UUID + "/assignments/create"
    CHILD_WRITE = CHILD_CREATE
    OPERATION = "22222222-2222-4222-a222-222222222222"
    AUTHORITY = "33333333-3333-4333-b333-333333333333"
    COMMAND = {"kind": "create", "authorityId": AUTHORITY, "lessonId": "square-root-function",
               "dueOn": "2028-02-29", "operationId": OPERATION}
    RECEIPT = {"assignmentId": UUID, "status": "active"}

    def test_both_exact_scopes_and_source_bound_lessons(self):
        """Only the fixed command and correct paired cookie are forwarded."""
        self.authenticate()
        token = self.csrf()
        for path in (self.CHILD_CREATE, self.OFFERING_CREATE):
            for lesson in ("square-root-function", "why-earth-supports-life"):
                command = {**self.COMMAND, "lessonId": lesson}
                result = self.post(path, token, body=json.dumps(command),
                                   HTTP_AUTHORIZATION="Bearer synthetic", HTTP_X_CSRF_TOKEN="untrusted")
                self.assertEqual(result.status_code, 200)
                self.assertEqual(result.json(), self.RECEIPT)
                self.assert_private(result)
                self.native.assert_called_once_with(
                    path, json.dumps(command, separators=(",", ":")).encode("ascii"),
                    COOKIE, token, strict_json=True)
                self.native.reset_mock()

    def test_independent_flags_and_existing_cancel_default_off(self):
        """Each write has its own release gate and needs the two existing flags."""
        self.authenticate()
        token = self.csrf()
        for flag in ("FAMILY_CLASSROOM_BFF_ENABLED", "FAMILY_ASSIGNMENT_HISTORY_BFF_ENABLED",
                     "FAMILY_ASSIGNMENT_CREATE_BFF_ENABLED"):
            with override_settings(**{flag: False}):
                for path in (self.CHILD_CREATE, self.OFFERING_CREATE):
                    response = self.post(path, token)
                    self.assertEqual(response.status_code, 404)
                    self.assert_private(response)
        cancel = {"kind": "cancel", "assignmentId": UUID, "operationId": self.OPERATION}
        for path in (CHILDREN + "/123/assignments/cancel", OFFERINGS + "/" + UUID + "/assignments/cancel"):
            self.assertEqual(self.post(path, token, body=json.dumps(cancel)).status_code, 404)
        self.native.assert_not_called()

    def test_creation_flag_environment_strict(self):
        """Missing or literal 0 is disabled; malformed values fail startup."""
        env = os.environ.copy()
        env.pop("SUMLAUDE_ASSIGNMENT_CREATE_BFF_ENABLED", None)
        script = "from config.settings import FAMILY_ASSIGNMENT_CREATE_BFF_ENABLED as f; print(f)"
        for value, expected in ((None, "False"), ("0", "False"), ("1", "True")):
            if value is not None:
                env["SUMLAUDE_ASSIGNMENT_CREATE_BFF_ENABLED"] = value
            result = subprocess.run([sys.executable, "-c", script], env=env,
                                    capture_output=True, text=True, check=True)
            self.assertEqual(result.stdout.strip(), expected)
        env["SUMLAUDE_ASSIGNMENT_CREATE_BFF_ENABLED"] = "true"
        result = subprocess.run([sys.executable, "-c", script], env=env, capture_output=True, text=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("invalid assignment creation release flag", result.stderr)

    def test_requires_real_paired_adult_origin_and_session_csrf(self):
        """Creation shares the real CSRF and adult session protection, not just a header."""
        for path in (self.CHILD_CREATE, self.OFFERING_CREATE):
            self.assertEqual(self.post(path, self.csrf()).status_code, 401)
            for overrides in ({"age":"pending"}, {"age":"guardian"},
                              {"absolute_deadline":int(time.time())-1}):
                self.authenticate(**overrides)
                response = self.post(path, self.csrf())
                self.assertEqual(response.status_code, 401)
                self.assert_private(response)
        self.authenticate()
        token = self.csrf()
        for path in (self.CHILD_CREATE, self.OFFERING_CREATE):
            self.assertEqual(self.post(path, None, HTTP_X_CSRF_TOKEN="f"*64).status_code, 403)
            self.assertEqual(self.post(path, "wrong").status_code, 403)
            self.assertEqual(self.post(path, token, origin="https://unapproved.example").status_code, 403)
        self.client.cookies["__Host-sumlaude_session"] = "d"*64
        self.assertEqual(self.post(token=token).status_code, 401)
        self.authenticate(origin=PUBLIC)
        canonical_token = self.csrf(host="sumlaude.com")
        self.assertEqual(self.post(token=canonical_token, origin=PUBLIC, host="sumlaude.com").status_code, 404)
        self.native.assert_not_called()

    def test_exact_post_only_no_query_or_noncanonical_scope(self):
        """No broad selector, arbitrary method or extra path is accepted."""
        self.authenticate()
        token = self.csrf()
        for path in (self.CHILD_CREATE, self.OFFERING_CREATE):
            for response in (self.client.get(path, secure=True), self.client.options(path, secure=True),
                             self.client.delete(path, secure=True,
                                                HTTP_ORIGIN=APP, HTTP_X_CSRFTOKEN=token)):
                self.assertEqual(response.status_code, 405)
                self.assertEqual(response["Allow"], "POST")
                self.assert_private(response)
            self.assertEqual(self.post(path + "?scope=other", token).status_code, 400)
        for path in (self.CHILD_CREATE + "/", self.OFFERING_CREATE + "/",
                     CHILDREN + "/0/assignments/create", CHILDREN + "/01/assignments/create",
                     CHILDREN + "/2147483648/assignments/create",
                     OFFERINGS + "/unknown/assignments/create",
                     OFFERINGS + "/AAAAAAAA-AAAA-4AAA-8AAA-AAAAAAAAAAAA/assignments/create"):
            self.assertEqual(self.post(path, token).status_code, 404)
        self.native.assert_not_called()

    def test_exact_command_real_civil_date_and_no_extra_fields(self):
        """JSON, lesson ID, opaque authority, operation UUIDv4 and date are strict."""
        self.authenticate()
        token = self.csrf()
        bad = [
            b"not json", b"[]", b"{}", b"null", b"\xff",
            json.dumps({**self.COMMAND, "kind": "cancel"}),
            json.dumps({**self.COMMAND, "assignmentId": UUID}),
            json.dumps({**self.COMMAND, "actorUserId": 123}),
            json.dumps({**self.COMMAND, "authorityId": "opaque"}),
            json.dumps({**self.COMMAND, "authorityId": False}),
            json.dumps({**self.COMMAND, "authorityId": "AAAAAAAA-AAAA-4AAA-8AAA-AAAAAAAAAAAA"}),
            json.dumps({**self.COMMAND, "lessonId": "synthetic-lesson"}),
            json.dumps({**self.COMMAND, "lessonId": []}),
            json.dumps({**self.COMMAND, "operationId": "22222222-2222-3222-a222-222222222222"}),
            json.dumps({**self.COMMAND, "operationId": "22222222-2222-4222-1222-222222222222"}),
            json.dumps({**self.COMMAND, "operationId": self.OPERATION.upper()}),
            '{"dueOn":"2028-02-29",'+json.dumps(self.COMMAND)[1:],
        ]
        bad.extend(json.dumps({**self.COMMAND, "dueOn": due}) for due in
                   ("2027-02-29", "2028-02-30", "2028-2-29", "20280229", "2028-W09-2",
                    "2028-02-29T00:00:00Z", "0000-01-01", None, 20280229, []))
        for body in bad:
            response = self.post(token=token, body=body)
            self.assertEqual(response.status_code, 400, body)
            self.assert_private(response)
        self.assertEqual(self.post(token=token, body="x"*1025).status_code, 413)
        self.assertEqual(self.post(token=token, content_type="text/plain").status_code, 415)
        self.native.assert_not_called()

    def test_native_denial_and_exact_active_receipt(self):
        """Do not leak Native details or report an invalid write as committed."""
        self.authenticate()
        token = self.csrf()
        for status in (400, 401, 403, 404, 409, 422):
            self.native.return_value = (status, {"private": "synthetic detail"})
            response = self.post(token=token)
            self.assertEqual(response.status_code, status)
            self.assertEqual(response.json(), {"error": "classroom unavailable"})
            self.assert_private(response)
        for result in (
            None, (201, self.RECEIPT), (302, {}), (200, []), (200, {"status": "active"}),
            (200, {**self.RECEIPT, "authorityId": self.AUTHORITY}),
            (200, {**self.RECEIPT, "assignmentId": "opaque"}),
            (200, {**self.RECEIPT, "assignmentId": "AAAAAAAA-AAAA-4AAA-8AAA-AAAAAAAAAAAA"}),
            (200, {**self.RECEIPT, "status": "cancelled"}),
        ):
            self.native.return_value = result
            response = self.post(token=token)
            self.assertEqual(response.status_code, 503)
            self.assertEqual(response.json(), {"error": "classroom unavailable"})
            self.assert_private(response)

    def test_real_transport_create_fixed_native_csrf_challenge(self):
        """Reuse the cancellation transport and obtain Native session-bound CSRF."""
        self.authenticate()
        token = self.csrf()
        self.native.side_effect = _REAL_POST_FORWARD
        with mock.patch.object(formative.http.client, "HTTPConnection") as maker:
            challenge, mutation = mock.Mock(), mock.Mock()
            maker.side_effect = [challenge, mutation]
            native_csrf = "e"*64
            for connection, payload in ((challenge, {"csrfToken": native_csrf}), (mutation, self.RECEIPT)):
                upstream = connection.getresponse.return_value
                upstream.status = 200
                upstream.getheader.return_value = "application/json"
                upstream.read.return_value = json.dumps(payload).encode()
            result = self.post(token=token)
            self.assertEqual(result.status_code, 200)
            self.assert_private(result)
            self.assertEqual(maker.call_args_list, [mock.call("127.0.0.1", 18741, timeout=6)]*2)
            challenge.request.assert_called_once_with("GET", "/api/auth/csrf", headers={
                "Host": "app.sumlaude.com", "X-Forwarded-Proto": "https",
                "Cookie": "__Host-sumlaude_session=" + COOKIE, "Accept": "application/json",
            })
            mutation.request.assert_called_once_with("POST", self.CHILD_CREATE,
                body=json.dumps(self.COMMAND, separators=(",", ":")).encode("ascii"), headers={
                    "Host": "app.sumlaude.com", "X-Forwarded-Proto": "https",
                    "Accept": "application/json", "Content-Type": "application/json",
                    "Cookie": "__Host-sumlaude_session=" + COOKIE, "Origin": APP,
                    "Sec-Fetch-Site": "same-origin", "X-CSRF-Token": native_csrf,
                })
            for connection in (challenge, mutation):
                connection.close.assert_called_once()
            for media, raw in (
                ("text/application/json-like", json.dumps(self.RECEIPT).encode()),
                ("application/json",
                 ('{"assignmentId":"'+UUID+'","status":"cancelled","status":"active"}').encode()),
            ):
                maker.side_effect = [challenge, mutation]
                upstream = mutation.getresponse.return_value
                upstream.getheader.return_value = media
                upstream.read.return_value = raw
                self.assertEqual(self.post(token=token).status_code, 503)
