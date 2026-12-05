"""File: services/identity/tests/test_school_admin_dev.py
Purpose: Verify the exact private school-admin DEV settings and route boundary.
Related: config/{settings,school_admin_dev_settings,school_admin_dev_urls}.py,
    identity_bff/views.py, tests/test_school_admin.py.
No external provider, real database, host changes or live secrets are used.
"""
import json
import os
from pathlib import Path
import subprocess
import sys
import unittest

from cryptography.fernet import Fernet

# Section: A clean child interpreter loads actual settings without inheriting
# production credentials. Host mocking is confined to that test interpreter.
ROOT = Path(__file__).resolve().parents[1]
MODULE = "config.school_admin_dev_settings"
ORIGIN = "https://school-admin-dev.localhost:18444"
ISSUER = "https://truexdevelopment.tail52e570.ts.net/realms/omnilyzer-school-admin-dev"
DSN = ("host=/run/sumlaude-school-admin-dev port=5432 dbname=sumlaude_learning "
       "user=sumlaude_school_admin_dev_bff password=synthetic-only")
ENV = {
    "DJANGO_SETTINGS_MODULE": MODULE,
    "SUMLAUDE_SCHOOL_ADMIN_PRIVATE_DEV_APPROVED": "1",
    "DJANGO_SECRET_KEY": "synthetic_" + "a" * 64,
    "TOKEN_FERNET_KEY": Fernet.generate_key().decode(),
    "PRODUCT_ORIGIN": ORIGIN,
    "OIDC_ISSUER": ISSUER,
    "OIDC_CLIENT_ID": "sumlaude-school-admin-dev",
    "OIDC_CLIENT_SECRET": "synthetic-only",
    "SUMLAUDE_ISSUER_DSN": "dbname=disabled_admin_dev_learner",
    "SUMLAUDE_SCHOOL_ADMIN_ENABLED": "1",
    "SUMLAUDE_SCHOOL_ADMIN_DSN": DSN,
    "SUMLAUDE_SCHOOL_ADMIN_KEY_HEX": "a" * 64,
    "IDENTITY_PG_DATABASE": "m01_school_admin_dev_identity",
    "IDENTITY_PG_USER": "m01_school_admin_dev_identity",
    "IDENTITY_PG_PASSWORD": "synthetic-only",
    "IDENTITY_PG_HOST": "127.0.0.1",
    "IDENTITY_PG_PORT": "5432",
}

# Section: Actual middleware and routing with only the external authorities
# mocked. This proves the isolated configuration, not a real provider login.
BROWSER = r"""
import django
django.setup()
from django.conf import settings
from django.test import Client, override_settings
from django.urls import resolve, Resolver404
from identity_bff import oidc, issuer, school_admin
from contextlib import nullcontext
from unittest import mock

assert settings.SCHOOL_ADMIN_PRIVATE_DEV
assert settings.ROOT_URLCONF == "config.school_admin_dev_urls"
assert settings.SESSION_COOKIE_NAME == "__Host-omnilyzer_school_admin_dev"
assert settings.CSRF_USE_SESSIONS and settings.SESSION_COOKIE_HTTPONLY
assert settings.OIDC_REDIRECT_URI == settings.PRODUCT_ORIGIN + "/auth/callback"
assert settings.ALLOWED_HOSTS == ["school-admin-dev.localhost"]
assert not settings.CANONICAL_AUTH_ENABLED and not settings.GUARDIAN_EMAIL_ENABLED
assert settings.SECURE_SSL_REDIRECT
for path in ("/auth/age-choice", "/auth/guardian", "/auth/guardian-request",
             "/auth/guardian-continue", "/auth/refresh", "/api/valoria/context",
             "/api/valoria/learning/courses/11111111-1111-4111-8111-111111111111/formative/math"):
    try:
        resolve(path)
    except Resolver404:
        continue
    raise AssertionError("unexpected mounted learner route")
org, program = "11111111-1111-4111-8111-111111111111", "22222222-2222-4222-8222-222222222222"
principal = {"issuer": settings.OIDC_ISSUER, "sub": "synthetic-verified-administrator"}
tokens = {"id_token":"synthetic", "access_token":"synthetic", "refresh_token":"synthetic", "expires_in":300}
route = "/api/valoria/school-admin/organizations/"+org+"/programs/"+program+"/curriculum"
with override_settings(SESSION_ENGINE="django.contrib.sessions.backends.cache",
    CACHES={"default":{"BACKEND":"django.core.cache.backends.locmem.LocMemCache"}}), mock.patch.object(
    school_admin, "locked_identity", side_effect=lambda request:nullcontext()), mock.patch.object(
    oidc, "authorize", return_value=settings.OIDC_ISSUER+"/protocol/openid-connect/auth"), mock.patch.object(
    oidc, "exchange", return_value=tokens), mock.patch.object(
    oidc, "refresh", return_value=tokens), mock.patch.object(
    oidc, "verify_id", return_value=principal), mock.patch.object(
    issuer, "issue", side_effect=AssertionError("learner issuance forbidden")), mock.patch.object(
    school_admin, "issue", return_value={"digest":"a"*64,"expires_at":123}), mock.patch.object(
    school_admin, "execute", return_value={"activeAdoption":None,"overlays":[]}), mock.patch.object(
    school_admin, "revoke"), mock.patch.object(oidc,"revoke_provider",return_value=True):
    c=Client(enforce_csrf_checks=True, HTTP_HOST="school-admin-dev.localhost:18444")
    assert c.get("/auth/session", secure=True).json()=={"authenticated":False}
    assert c.get("/auth/login", secure=True, HTTP_HOST="app.sumlaude.com").status_code==400
    assert c.get("/auth/login", secure=True, HTTP_HOST="school-admin-dev.localhost").status_code==400
    assert c.get("/auth/login", secure=True, HTTP_HOST="school-admin-dev.localhost:18445").status_code==400
    assert c.get("/auth/login", secure=True).status_code==302
    state=c.session["transaction"]["state"]
    callback=c.get("/auth/callback", {"state":state,"code":"synthetic"},secure=True)
    assert callback.status_code==302 and callback["Location"]=="/school-admin/"
    assert c.get("/auth/session",secure=True).json()=={
        "authenticated":True,"productAuthorized":"school-admin-check-required"}
    assert "s03_digest" not in c.session
    assert "__Host-omnilyzer_identity" not in c.cookies
    # Existing callback deletes the learner cookie; Django's test client
    # retains the empty, expired deletion morsel rather than removing it.
    if "__Host-sumlaude_session" in c.cookies:
        learner=c.cookies["__Host-sumlaude_session"]
        assert learner.value=="" and str(learner["max-age"])=="0"
    cookie=c.cookies[settings.SESSION_COOKIE_NAME]
    assert cookie["secure"] and cookie["httponly"] and not cookie["domain"]
    csrf=c.get("/auth/csrf",secure=True).json()["csrf_token"]
    payload={"organizationId":org,"programId":program}
    denied=c.post("/auth/school-admin",payload,content_type="application/json",secure=True,
                  HTTP_ORIGIN="https://app.sumlaude.com",HTTP_X_CSRFTOKEN=csrf)
    assert denied.status_code==403
    activated=c.post("/auth/school-admin",payload,content_type="application/json",secure=True,
                     HTTP_ORIGIN=settings.PRODUCT_ORIGIN,HTTP_X_CSRFTOKEN=csrf)
    assert activated.status_code==200 and activated.json()["schoolAdmin"]
    current=c.get("/auth/csrf",secure=True).json()["csrf_token"]
    assert c.post(route,{"action":"status"},content_type="application/json",secure=True,
                  HTTP_ORIGIN=settings.PRODUCT_ORIGIN,HTTP_X_CSRFTOKEN=csrf).status_code==403
    assert c.post(route,{"action":"status"},content_type="application/json",secure=True,
                  HTTP_ORIGIN=settings.PRODUCT_ORIGIN,HTTP_X_CSRFTOKEN=current).status_code==200
    assert c.post("/auth/logout",{},content_type="application/json",secure=True,
                  HTTP_ORIGIN=settings.PRODUCT_ORIGIN,HTTP_X_CSRFTOKEN=current).status_code==200
print("PRIVATE_DEV_BOUNDARY_PASS")
"""


class PrivateSchoolAdminConfigurationTests(unittest.TestCase):
    """Exercise exact settings in separate, credential-free interpreters."""

    def run_config(self, *, changes=None, host="truexdevelopment", uid=1000, body=None):
        """Run actual config import with a test-only host identity and bounded environment."""
        env = {"PATH":os.environ.get("PATH","/usr/bin:/bin"), **ENV}
        env.update(changes or {})
        code = ("import socket,os\n"
                "socket.gethostname=lambda:"+repr(host)+"\n"
                "os.geteuid=lambda:"+repr(uid)+"\n"
                + (body or "import django;django.setup();print('CONFIG_PASS')"))
        return subprocess.run([sys.executable,"-c",code],cwd=ROOT,env=env,
                              text=True,capture_output=True,timeout=15)

    def test_inactive_service_consumes_exact_phase_a_boundary(self):
        """The proposed unit uses only the installed S03 identity and pinned app."""
        unit=(ROOT/"sumlaude-school-admin-dev.service.review").read_text()
        directives=[line for line in unit.splitlines()
                    if line and not line.startswith("#")]
        release="/opt/sumlaude-school-admin-dev/releases/eacd4d33f7c0a2387aaa840a88b3c513d88e5c74"
        for value in (
                "AssertHost=truexdevelopment",
                "AssertPathExists=/var/lib/sumlaude-school-admin-dev/verified",
                "AssertPathExists=/var/lib/sumlaude-school-admin-dev/resume-verified",
                "AssertPathExists=!/var/lib/sumlaude-school-admin-dev/recovered",
                "AssertPathExists=/run/sumlaude-school-admin-dev/.s.PGSQL.5432",
                "AssertPathExists=/etc/sumlaude-school-admin-dev/owner-approved-go",
                "User=sumlaude-school-admin-dev",
                "Group=sumlaude-school-admin-dev",
                "WorkingDirectory="+release+"/services/identity",
                "Environment=DJANGO_SETTINGS_MODULE="+MODULE,
                "Environment=PRODUCT_ORIGIN="+ORIGIN,
                "Environment=OIDC_ISSUER="+ISSUER,
                "Restart=no", "NoNewPrivileges=yes", "ProtectHome=yes",
                "ProtectSystem=strict", "CapabilityBoundingSet=", "AmbientCapabilities="):
            self.assertIn(value,directives)
        self.assertEqual([line for line in directives if line.startswith("EnvironmentFile=")],[
            "EnvironmentFile=/etc/sumlaude-school-admin-dev/db.env",
            "EnvironmentFile=/etc/sumlaude-school-admin-dev/identity.env",
            "EnvironmentFile=/etc/sumlaude-school-admin-dev/oidc.env"])
        starts=[line for line in directives if line.startswith("ExecStart=")]
        self.assertEqual(len(starts),1)
        self.assertTrue(starts[0].startswith("ExecStart="+release+"/.venv/bin/python -m gunicorn "))
        self.assertIn("--bind 127.0.0.1:18740 ",starts[0])
        self.assertNotIn("--access-logfile",starts[0])
        self.assertNotIn("[Install]",directives)
        self.assertFalse(any("sudo " in line or "docker exec" in line for line in directives))

    def test_private_dev_exact_browser_contract(self):
        """Actual route resolution, origin, cookies and CSRF remain private."""
        result=self.run_config(body=BROWSER)
        self.assertEqual(result.returncode,0,result.stderr)
        self.assertIn("PRIVATE_DEV_BOUNDARY_PASS",result.stdout)

    def test_private_dev_wrong_host_root_or_missing_approval_denied(self):
        """A DEV settings import cannot start on a production host or as root."""
        for kwargs in ({"host":"truexmainserver"},{"host":"omnilyzerdev"},{"uid":0},
                       {"changes":{"SUMLAUDE_SCHOOL_ADMIN_PRIVATE_DEV_APPROVED":"0"}}):
            with self.subTest(kwargs=kwargs):
                result=self.run_config(**kwargs)
                self.assertNotEqual(result.returncode,0)
                self.assertNotIn("CONFIG_PASS",result.stdout)

    def test_private_dev_forbidden_configuration_denied(self):
        """No generic alternate origins, prod issuer, routes or DB destinations."""
        cases = {
            "PRODUCT_ORIGIN":"https://app.sumlaude.com",
            "OIDC_ISSUER":"https://login.omnilyzer.ai/realms/omnilyzer",
            "OIDC_CLIENT_ID":"sumlaude-confidential",
            "SUMLAUDE_CANONICAL_AUTH_ENABLED":"1",
            "SUMLAUDE_GUARDIAN_EMAIL_ENABLED":"1",
            "SUMLAUDE_ISSUER_DSN":"dbname=sumlaude_learning",
            "SUMLAUDE_SCHOOL_ADMIN_ENABLED":"0",
            "SUMLAUDE_SCHOOL_ADMIN_DSN":DSN.replace("/run/sumlaude-school-admin-dev","127.0.0.1"),
            "IDENTITY_PG_DATABASE":"identity",
            "IDENTITY_PG_USER":"postgres",
            "IDENTITY_PG_HOST":"192.0.2.1",
            "PGHOSTADDR":"192.0.2.1",
        }
        for name,value in cases.items():
            with self.subTest(setting=name):
                result=self.run_config(changes={name:value})
                self.assertNotEqual(result.returncode,0)
                self.assertNotIn("CONFIG_PASS",result.stdout)

    def test_legacy_dev_realm_cannot_issue_school_admin_identity(self):
        """Enforce the exact issuer for the dedicated school administrator pilot."""
        legacy = ISSUER.removesuffix("/omnilyzer-school-admin-dev") + "/omnilyzer-dev"
        result = self.run_config(changes={"OIDC_ISSUER": legacy})
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("exact private DEV issuer and dedicated client required", result.stderr)

    def test_startup_realm_template_matches_the_disabled_pilot_contract(self):
        """Inspect the review JSON as rendered by the local test interpreter."""
        renderer = ROOT / "ops/render_school_admin_dev_realm.py"
        result = subprocess.run(
            [sys.executable, "-I", "-B", "-c",
             "import runpy,sys;sys.path.insert(0,sys.argv[1]);"
             "runpy.run_path(sys.argv[2],run_name='__main__')",
             str(renderer.parent), str(renderer)],
            capture_output=True, text=True, timeout=10, check=True,
        )
        realm = json.loads(result.stdout)
        self.assertEqual(realm["realm"], ISSUER.rsplit("/", 1)[1])
        self.assertEqual(realm["sslRequired"], "all")
        self.assertFalse(realm["registrationAllowed"])
        client, = realm["clients"]
        self.assertEqual(client["clientId"], ENV["OIDC_CLIENT_ID"])
        self.assertEqual(client["redirectUris"], [ORIGIN + "/auth/callback"])
        self.assertEqual(client["webOrigins"], [ORIGIN])
        self.assertEqual(client["attributes"]["pkce.code.challenge.method"], "S256")
        self.assertTrue(client["standardFlowEnabled"])
        for flag in ("enabled", "publicClient", "implicitFlowEnabled", "directAccessGrantsEnabled",
                     "serviceAccountsEnabled", "fullScopeAllowed"):
            self.assertFalse(client[flag], flag)
        self.assertNotIn("secret", client)
        self.assertEqual(len(realm["users"]), 3)
        for user in realm["users"]:
            self.assertFalse(user["enabled"])
            self.assertFalse(user["groups"])
            self.assertNotIn("credentials", user)
            self.assertNotIn("realmRoles", user)
            self.assertNotIn("clientRoles", user)

    def test_production_module_still_rejects_private_origin_or_issuer(self):
        """The approval variable alone cannot enable the private DEV boundary."""
        base={"DJANGO_SETTINGS_MODULE":"config.settings"}
        result=self.run_config(changes=base)
        self.assertNotEqual(result.returncode,0)
        result=self.run_config(changes={**base,"PRODUCT_ORIGIN":"https://app.sumlaude.com"})
        self.assertNotEqual(result.returncode,0)
        # The exact existing production source still imports with its own
        # origin/issuer; the extra DEV approval variable grants no access.
        result=self.run_config(changes={**base,"PRODUCT_ORIGIN":"https://app.sumlaude.com",
            "OIDC_ISSUER":"https://login.omnilyzer.ai/realms/omnilyzer"},
            body="import django;django.setup();from django.conf import settings;assert not settings.SCHOOL_ADMIN_PRIVATE_DEV;assert settings.ROOT_URLCONF=='config.urls';print('CONFIG_PASS')")
        self.assertEqual(result.returncode,0,result.stderr)
        self.assertIn("CONFIG_PASS",result.stdout)
