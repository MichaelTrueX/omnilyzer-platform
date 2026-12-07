"""File: services/identity/config/settings.py
Purpose: Fail-closed configuration of the dedicated Sumlaude browser BFF using
    the shared Keycloak issuer, separate PostgreSQL sessions and S03 admission.
Related: services/identity/config/urls.py, services/identity/identity_bff/views.py,
    services/identity/tests/test_identity.py, services/identity/omnilyzer-identity.service.
"""
import os
import socket
from pathlib import Path
from urllib.parse import urlparse
from cryptography.fernet import Fernet

BASE_DIR = Path(__file__).resolve().parent.parent


def required(name):
    """Fail closed when a mandatory existing runtime setting is absent."""
    value = os.environ.get(name, "")
    if not value:
        raise RuntimeError("required identity configuration missing: " + name)
    return value


SECRET_KEY = required("DJANGO_SECRET_KEY")
if len(SECRET_KEY) < 50:
    raise RuntimeError("Django signing key too short")
TOKEN_FERNET_KEY = required("TOKEN_FERNET_KEY").encode()
try:
    Fernet(TOKEN_FERNET_KEY)
except (ValueError, TypeError) as exc:
    raise RuntimeError("invalid token encryption key") from exc

DEBUG = False
# A distinct settings module is required for the narrowly scoped DEV pilot.
# The normal production config remains fixed to its accepted public origin.
SCHOOL_ADMIN_PRIVATE_DEV = os.environ.get("DJANGO_SETTINGS_MODULE") == "config.school_admin_dev_settings"
if SCHOOL_ADMIN_PRIVATE_DEV:
    if socket.gethostname().split(".")[0] != "truexdevelopment" or os.geteuid() == 0:
        raise RuntimeError("private school administrator DEV host required")
    if os.environ.get("SUMLAUDE_SCHOOL_ADMIN_PRIVATE_DEV_APPROVED") != "1":
        raise RuntimeError("private school administrator DEV configuration not approved")
_PRIVATE_DEV_ORIGIN = "https://school-admin-dev.localhost:18444"
_PRIVATE_DEV_ISSUER = "https://truexdevelopment.tail52e570.ts.net/realms/omnilyzer-school-admin-dev"
# Section: Preserve the active app host and require an explicit OFF-by-default
# release flag before the SAME existing BFF may serve canonical public lessons.
# Neither host may set Domain cookies or accept wildcard callback URLs.
PRODUCT_ORIGIN = required("PRODUCT_ORIGIN").rstrip("/")
if PRODUCT_ORIGIN != (_PRIVATE_DEV_ORIGIN if SCHOOL_ADMIN_PRIVATE_DEV else "https://app.sumlaude.com"):
    raise RuntimeError("product origin must equal approved Sumlaude HTTPS origin")
parsed = urlparse(PRODUCT_ORIGIN)
if parsed.scheme != "https" or not parsed.hostname or parsed.path or parsed.query or parsed.fragment:
    raise RuntimeError("product origin must be exact HTTPS host")
CANONICAL_ORIGIN = "https://sumlaude.com"
_canonical_flag = os.environ.get("SUMLAUDE_CANONICAL_AUTH_ENABLED", "0")
if _canonical_flag not in ("0", "1"):
    raise RuntimeError("invalid canonical identity release flag")
CANONICAL_AUTH_ENABLED = _canonical_flag == "1"
if SCHOOL_ADMIN_PRIVATE_DEV and CANONICAL_AUTH_ENABLED:
    raise RuntimeError("canonical public auth forbidden in private DEV")
ALLOWED_HOSTS = [parsed.hostname]
if CANONICAL_AUTH_ENABLED:
    ALLOWED_HOSTS.append("sumlaude.com")
# No cross-host trusted-origin exception. Django's ordinary same-origin CSRF
# check remains, plus an exact Origin check before any unsafe BFF request.
CSRF_TRUSTED_ORIGINS = [PRODUCT_ORIGIN]
OIDC_ISSUER = required("OIDC_ISSUER").rstrip("/")
if urlparse(OIDC_ISSUER).scheme != "https":
    raise RuntimeError("OIDC issuer must be HTTPS")
OIDC_CLIENT_ID = required("OIDC_CLIENT_ID")
OIDC_CLIENT_SECRET = required("OIDC_CLIENT_SECRET")
if SCHOOL_ADMIN_PRIVATE_DEV and (OIDC_ISSUER != _PRIVATE_DEV_ISSUER
        or OIDC_CLIENT_ID != "sumlaude-school-admin-dev"):
    raise RuntimeError("exact private DEV issuer and dedicated client required")
OIDC_REDIRECT_URI = PRODUCT_ORIGIN + "/auth/callback"
SUMLAUDE_ISSUER_DSN = required("SUMLAUDE_ISSUER_DSN")
SUMLAUDE_ISSUE_FUNCTION = os.environ.get(
    "SUMLAUDE_ISSUE_FUNCTION", "sumlaude_auth.issue_admitted_oidc_session")
SUMLAUDE_REVOKE_FUNCTION = os.environ.get(
    "SUMLAUDE_REVOKE_FUNCTION", "sumlaude_auth.revoke_issued_oidc_session")
IDENTITY_IDLE_SECONDS = 1800
IDENTITY_ABSOLUTE_SECONDS = 28800
PRODUCT_SESSION_SECONDS = 600
# Production-first GTM pilot: no product cookie until an authenticated
# account holder explicitly declares 18+ through the CSRF-protected BFF.
# Ordinary adult declaration is NOT age verification. Existing S03 secure
# issuer remains the only authorization authority after this choice.
REQUIRE_GTM_ADULT_CHOICE = True
_guardian_flag = os.environ.get("SUMLAUDE_GUARDIAN_EMAIL_ENABLED", "0")
if _guardian_flag not in ("0", "1"):
    raise RuntimeError("invalid guardian email release flag")
GUARDIAN_EMAIL_ENABLED = _guardian_flag == "1"
if SCHOOL_ADMIN_PRIVATE_DEV and GUARDIAN_EMAIL_ENABLED:
    raise RuntimeError("guardian email forbidden in private administrator DEV")


# Section: School administration is separately approved and OFF by default.
# Reuse BFF session/CSRF and S03 SQL116 with one dedicated restricted login
# (sessions bind to that login) and a separate server-only 32-byte HMAC key.
_school_admin_flag = os.environ.get("SUMLAUDE_SCHOOL_ADMIN_ENABLED", "0")
if _school_admin_flag not in ("0", "1"):
    raise RuntimeError("invalid school administrator release flag")
SCHOOL_ADMIN_ENABLED = _school_admin_flag == "1"
SCHOOL_ADMIN_DSN = os.environ.get("SUMLAUDE_SCHOOL_ADMIN_DSN", "")
_school_admin_key = os.environ.get("SUMLAUDE_SCHOOL_ADMIN_KEY_HEX", "")
SCHOOL_ADMIN_ATTESTATION_KEY = b""
if SCHOOL_ADMIN_ENABLED:
    if (not SCHOOL_ADMIN_DSN
            or SCHOOL_ADMIN_DSN == SUMLAUDE_ISSUER_DSN
            or len(_school_admin_key) != 64
            or any(char not in "0123456789abcdef" for char in _school_admin_key)
            or OIDC_ISSUER != (_PRIVATE_DEV_ISSUER if SCHOOL_ADMIN_PRIVATE_DEV
                               else "https://login.omnilyzer.ai/realms/omnilyzer")):
        raise RuntimeError("dedicated school administrator configuration required")
    SCHOOL_ADMIN_ATTESTATION_KEY = bytes.fromhex(_school_admin_key)

ROOT_URLCONF = "config.school_admin_dev_urls" if SCHOOL_ADMIN_PRIVATE_DEV else "config.urls"
USE_TZ = True
DEFAULT_AUTO_FIELD = "django.db.models.BigAutoField"
INSTALLED_APPS = ["django.contrib.contenttypes", "django.contrib.sessions", "identity_bff"]
MIDDLEWARE = [
    "django.middleware.security.SecurityMiddleware",
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.middleware.common.CommonMiddleware",
    "identity_bff.views.ExactOriginMiddleware",
    "django.middleware.csrf.CsrfViewMiddleware",
    "django.middleware.clickjacking.XFrameOptionsMiddleware",
]
X_FRAME_OPTIONS = "DENY"
SESSION_ENGINE = "django.contrib.sessions.backends.db"
SESSION_COOKIE_NAME = ("__Host-omnilyzer_school_admin_dev" if SCHOOL_ADMIN_PRIVATE_DEV
                       else "__Host-omnilyzer_identity")
SESSION_COOKIE_SECURE = True
SESSION_COOKIE_HTTPONLY = True
SESSION_COOKIE_SAMESITE = "Lax"
SESSION_COOKIE_PATH = "/"
SESSION_COOKIE_AGE = IDENTITY_IDLE_SECONDS
# In-lock admin finalization must not be followed by an outer stale resave.
SESSION_SAVE_EVERY_REQUEST = False
CSRF_COOKIE_SECURE = True
CSRF_COOKIE_HTTPONLY = False
CSRF_COOKIE_SAMESITE = "Lax"
CSRF_COOKIE_PATH = "/"
# Store the CSRF secret in the same server-side Django session as the
# confidential Keycloak principal. Existing /auth/csrf returns a masked token
# to S01; no browser-readable standalone CSRF secret or bearer token is used.
CSRF_USE_SESSIONS = True
SECURE_SSL_REDIRECT = True
SECURE_HSTS_SECONDS = 31536000
SECURE_HSTS_INCLUDE_SUBDOMAINS = False
# Front proxy MUST overwrite and strip client-supplied X-Forwarded-Proto.
SECURE_PROXY_SSL_HEADER = ("HTTP_X_FORWARDED_PROTO", "https")
DATABASES = {"default": {
    "ENGINE": "django.db.backends.postgresql",
    "NAME": required("IDENTITY_PG_DATABASE"),
    "USER": required("IDENTITY_PG_USER"),
    "PASSWORD": required("IDENTITY_PG_PASSWORD"),
    "HOST": required("IDENTITY_PG_HOST"),
    "PORT": os.environ.get("IDENTITY_PG_PORT", "5432"),
    "CONN_MAX_AGE": 0,
    "OPTIONS": {"connect_timeout": 5},
}}

# Section: Private DEV is admin-only and cannot connect to learner services.
# The dedicated source-reviewed operator supplies exactly these connection
# identifiers; a non-production client secret and keys remain outside Git.
if SCHOOL_ADMIN_PRIVATE_DEV:
    # libpq environment defaults must not replace the explicit socket/host.
    if any(name.startswith("PG") for name in os.environ):
        raise RuntimeError("inherited libpq environment forbidden in private DEV")
    if (os.environ["PRODUCT_ORIGIN"] != _PRIVATE_DEV_ORIGIN
            or os.environ["OIDC_ISSUER"] != _PRIVATE_DEV_ISSUER):
        raise RuntimeError("private DEV endpoints must be exact")
    from psycopg import ProgrammingError
    from psycopg.conninfo import conninfo_to_dict
    try:
        _admin_conn = conninfo_to_dict(SCHOOL_ADMIN_DSN)
    except (ValueError, ProgrammingError):
        raise RuntimeError("invalid private DEV database configuration") from None
    if (not SCHOOL_ADMIN_ENABLED
            or SUMLAUDE_ISSUER_DSN != "dbname=disabled_admin_dev_learner"
            or DATABASES["default"]["NAME"] != "m01_school_admin_dev_identity"
            or DATABASES["default"]["USER"] != "m01_school_admin_dev_identity"
            or DATABASES["default"]["HOST"] != "127.0.0.1"
            or DATABASES["default"]["PORT"] != "5432"
            or set(_admin_conn) != {"host", "port", "dbname", "user", "password"}
            or _admin_conn.get("host") != "/run/sumlaude-school-admin-dev"
            or _admin_conn.get("port") != "5432"
            or _admin_conn.get("dbname") != "sumlaude_learning"
            or _admin_conn.get("user") != "sumlaude_school_admin_dev_bff"
            or not _admin_conn.get("password")):
        raise RuntimeError("private DEV database isolation required")
    # Private HTTPS termination must preserve the existing security headers.
