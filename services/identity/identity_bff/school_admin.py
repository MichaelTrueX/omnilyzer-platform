"""File: services/identity/identity_bff/school_admin.py
Purpose: Bind existing confidential OIDC sessions to short-lived school-admin
    capabilities and execute the five existing STR-015 SQL operations atomically.
Related: school_admin_views.py, views.py, config/settings.py,
    ops/school_admin_sessions.sql.review, tests/test_school_admin.py,
    SHSLearningStudio PR389 SQL110/111 and sumlaude-school-admin-api.ts.
No browser bearer, learner admission, default DB pool or new dependency is used.
"""
from contextlib import contextmanager
from datetime import datetime, timezone
from functools import wraps
import hashlib
import hmac
from importlib import import_module
import json
import re
import secrets
import time
import uuid

from cryptography.fernet import Fernet, InvalidToken
from django.conf import settings
from django.db import DatabaseError, transaction
from django.contrib.sessions.exceptions import SessionInterrupted
from django.contrib.sessions.middleware import SessionMiddleware
from django.middleware.csrf import CsrfViewMiddleware
from django.http import JsonResponse
import psycopg

from . import issuer

# Section: Fixed purpose-specific capabilities and bounded request syntax.
SESSION_KEY = "school_admin"
ISSUER_ROLE = "sumlaude_school_admin_issuer"
ADMIN_ROLE = "sumlaude_curriculum_admin_api"
MAX_BODY = 262144
_HEX = re.compile(r"[0-9a-f]{64}\Z")
_UUID = re.compile(r"[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}\Z")
_KEY = re.compile(r"[a-z][a-z0-9._-]{0,99}\Z")
_SEGMENT = re.compile(r"[a-z][a-z0-9_-]{0,79}\Z")


class AdminError(issuer.AdmissionError):
    """Keep existing logout/callback compensation fail-closed on admin errors."""


class AdminDenied(AdminError):
    """The current identity, session or school authority is not authorized."""


class AdminUnavailable(AdminError):
    """Configuration, transaction or trusted response could not be verified."""


class AdminInputError(ValueError):
    """A browser request does not match the fixed curriculum contract."""


def _uuid(value):
    """Accept only full canonical UUID syntax, never an actor or URL alias."""
    if not isinstance(value, str) or not _UUID.fullmatch(value):
        raise AdminInputError("invalid identifier")
    return str(uuid.UUID(value))


def _fields(value, required, optional=()):
    """Reject missing and additional fields, including browser authority claims."""
    if (not isinstance(value, dict) or not set(required) <= set(value)
            or set(value) - set(required) - set(optional)):
        raise AdminInputError("invalid fields")
    return value


def _text(value, minimum, maximum, pattern=None):
    """Validate a bounded string and canonicalize the existing trim contract."""
    if not isinstance(value, str):
        raise AdminInputError("invalid text")
    if pattern is None:
        value = value.strip()
    try:
        value.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise AdminInputError("invalid Unicode text") from exc
    if chr(0) in value:
        raise AdminInputError("invalid text")
    if not minimum <= len(value) <= maximum or (pattern and not pattern.fullmatch(value)):
        raise AdminInputError("invalid text")
    return value


def _change(value):
    """Normalize one existing omit/reorder/add operation in stable field order."""
    action = value.get("action") if isinstance(value, dict) else None
    if not isinstance(action, str):
        raise AdminInputError("invalid change")
    extra = {"omit": (), "reorder": ("segmentKey", "position"),
             "add": ("segmentKey", "position", "lessonKey", "revisionKey")}.get(action)
    if extra is None:
        raise AdminInputError("invalid change")
    _fields(value, ("courseKey", "occurrenceKey", "explanation", "action") + extra)
    result = {
        "courseKey": _text(value["courseKey"], 1, 100, _KEY),
        "occurrenceKey": _text(value["occurrenceKey"], 1, 100, _KEY),
        "explanation": _text(value["explanation"], 8, 2000),
        "action": action,
    }
    if extra:
        result["segmentKey"] = _text(value["segmentKey"], 1, 80, _SEGMENT)
        position = value["position"]
        if type(position) is not int or not 1 <= position <= 3000:
            raise AdminInputError("invalid position")
        result["position"] = position
    if action == "add":
        for field in ("lessonKey", "revisionKey"):
            result[field] = _text(value[field], 1, 100, _KEY)
    return result


def validate_request(value):
    """Project exactly the five existing S03 actions; accept no actor or role."""
    action = value.get("action") if isinstance(value, dict) else None
    fields = {
        "status": ("action",),
        "create": ("action", "editionId", "operationId", "changes"),
        "publish": ("action", "overlayId", "sourceSha256", "evidenceRef"),
        "adopt": ("action", "editionId", "operationId"),
        "upgrade": ("action", "enrollmentId", "operationId"),
    }
    if not isinstance(action, str) or action not in fields:
        raise AdminInputError("invalid action")
    _fields(value, fields[action], ("overlayId",) if action == "adopt" else ())
    result = {"action": action}
    for field in ("editionId", "overlayId", "enrollmentId", "operationId"):
        if field in value:
            result[field] = _uuid(value[field])
    if action == "create":
        changes = value["changes"]
        if not isinstance(changes, list) or len(changes) > 100:
            raise AdminInputError("invalid changes")
        result["changes"] = [_change(item) for item in changes]
    if action == "publish":
        sha = value["sourceSha256"]
        if not isinstance(sha, str) or not _HEX.fullmatch(sha):
            raise AdminInputError("invalid source digest")
        result.update(sourceSha256=sha, evidenceRef=_text(value["evidenceRef"], 8, 512))
    return result


def _unique_object(pairs):
    """Reject duplicate JSON keys instead of choosing a hidden last authority."""
    result = {}
    for key, value in pairs:
        if key in result:
            raise AdminInputError("duplicate JSON field")
        result[key] = value
    return result


def read_json(request):
    """Read bounded JSON without duplicate keys or nonstandard numeric values."""
    try:
        length = request.META.get("CONTENT_LENGTH")
        if (request.content_type != "application/json"
                or (length and (not length.isdecimal() or int(length) > MAX_BODY))
                or len(request.body) > MAX_BODY):
            raise AdminInputError("invalid body")
        return json.loads(request.body.decode("utf-8"),
                          object_pairs_hook=_unique_object,
                          parse_constant=lambda value: _reject_constant())
    except (UnicodeError, ValueError, RecursionError) as exc:
        raise AdminInputError("invalid JSON") from exc


def _reject_constant():
    """Disallow NaN and Infinity in the strict JSON input contract."""
    raise AdminInputError("nonstandard JSON number")


# Section: Serialize a browser session lifecycle against concurrent admin use.
# Product-side session/link/school locks still belong to the operation's SAME
# Sumlaude transaction; this additional existing Django-row lock prevents a
# request loaded before logout from resurrecting or using a deleted identity.
@contextmanager
def locked_identity(request):
    """Reload and lock the real PostgreSQL Django session until the view ends."""
    if (settings.SESSION_ENGINE != "django.contrib.sessions.backends.db"
            or not settings.CSRF_USE_SESSIONS or settings.SESSION_SAVE_EVERY_REQUEST):
        raise AdminUnavailable("database sessions required")
    from django.contrib.sessions.models import Session
    previous_csrf = request.session.get("_csrftoken")
    key = request.session.session_key
    with transaction.atomic():
        if not key:
            # A new anonymous browser has no existing authority to lock.
            # Login/CSRF may create its first session inside this transaction.
            yield
            return
        row = Session.objects.select_for_update().filter(
            session_key=key, expire_date__gt=datetime.now(timezone.utc)).first()
        if row is None:
            raise AdminDenied("identity session expired")
        store = import_module(settings.SESSION_ENGINE).SessionStore(session_key=key)
        # CSRF middleware already checked the original loaded session. Reject
        # a secret rotated while this request waited for its database lock.
        current_csrf = store.get("_csrftoken")
        if request.method not in ("GET", "HEAD", "OPTIONS", "TRACE"):
            if (not isinstance(previous_csrf, str) or not isinstance(current_csrf, str)
                    or not hmac.compare_digest(previous_csrf, current_csrf)):
                raise AdminDenied("identity session changed")
        # GET /auth/csrf also waits here. Its earlier middleware META value
        # must not regenerate and persist the old secret after a rotation.
        if current_csrf is not None:
            request.META["CSRF_COOKIE"] = current_csrf
        else:
            request.META.pop("CSRF_COOKIE", None)
        request.session = store
        yield


def identity_session_lock(view):
    """Protect new admin views and relevant existing lifecycle routes when used."""
    @wraps(view)
    def locked(request, *args, **kwargs):
        """Keep feature-OFF existing learner routes byte-compatible in behavior."""
        if not settings.SCHOOL_ADMIN_ENABLED and not request.session.get(SESSION_KEY):
            return view(request, *args, **kwargs)
        issued_context = None
        try:
            with locked_identity(request):
                previous = request.session.get(SESSION_KEY)
                previous_digest = previous.get("digest") if isinstance(previous, dict) else None
                response = view(request, *args, **kwargs)
                current = request.session.get(SESSION_KEY)
                if isinstance(current, dict) and current.get("digest") != previous_digest:
                    issued_context = current
                # Django normally rotates/persists session CSRF after a view.
                # Finish both existing middleware phases while the row remains
                # locked, then prevent the outer middleware from saving stale
                # state after a concurrent refresh/logout has acquired it.
                response = CsrfViewMiddleware(lambda item: response).process_response(request, response)
                response = SessionMiddleware(lambda item: response).process_response(request, response)
                request.session.modified = False
                return response
        except AdminDenied:
            return JsonResponse({"error": "school administration unavailable"}, status=403)
        except (AdminUnavailable, DatabaseError, SessionInterrupted):
            # A final middleware save can fail after activation. Its Django
            # transaction has rolled back; revoke the server-only capability
            # too, without exposing secrets or claiming successful logout.
            if issued_context is not None:
                try:
                    revoke(issued_context)
                except AdminError:
                    pass
            return JsonResponse({"error": "school administration unavailable"}, status=503)
    return locked


# Section: Dedicated database roles, no shared learner/issuer credentials.
_ROLE_CHECK = """
SELECT current_user, session_user, current_database(),
 (SELECT rolcanlogin OR rolsuper OR rolbypassrls OR rolcreaterole
         OR rolcreatedb OR rolreplication FROM pg_roles WHERE rolname=current_user),
 (SELECT NOT rolcanlogin OR rolsuper OR rolbypassrls OR rolcreaterole
         OR rolcreatedb OR rolreplication FROM pg_roles WHERE rolname=session_user),
 EXISTS(SELECT 1 FROM pg_roles r WHERE r.rolname = ANY(%s)
        AND pg_has_role(session_user,r.oid,'MEMBER')),
 EXISTS(SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
        WHERE (n.nspname,c.relname) IN
         (('public','users'),('public','sumlaude_curriculum_api_keys'),
          ('sumlaude_private','external_identity_links'),
          ('sumlaude_private','school_admin_sessions'))
        AND (has_table_privilege(current_user,c.oid,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER')
          OR has_table_privilege(session_user,c.oid,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER')))
"""


@contextmanager
def _database(role):
    """Yield one checked connection; commit only after response and expiry checks."""
    dsn = (settings.SCHOOL_ADMIN_ISSUER_DSN if role == ISSUER_ROLE
           else settings.SCHOOL_ADMIN_DSN)
    if not dsn or role not in (ISSUER_ROLE, ADMIN_ROLE):
        raise AdminUnavailable("dedicated database configuration required")
    forbidden = ["sumlaude_app", "shs_app", "sumlaude_identity_issuer",
                 "sumlaude_identity_lookup_owner", "sumlaude_scope_owner",
                 ADMIN_ROLE if role == ISSUER_ROLE else ISSUER_ROLE]
    try:
        with psycopg.connect(dsn, connect_timeout=5) as connection:
            connection.execute("SET LOCAL lock_timeout='2s'")
            connection.execute("SET LOCAL statement_timeout='8s'")
            connection.execute("SET LOCAL idle_in_transaction_session_timeout='10s'")
            # Both role strings are compile-time constants, never request data.
            connection.execute("SET LOCAL ROLE " + role)
            row = connection.execute(_ROLE_CHECK, (forbidden,)).fetchone()
            if (not row or row[0] != role or row[2] != "sumlaude_learning"
                    or not isinstance(row[1], str) or row[1] in forbidden + [role, "postgres"]
                    or any(value is not False for value in row[3:])):
                raise AdminUnavailable("database capability denied")
            yield connection
    except psycopg.Error as exc:
        # Never expose SQL, connection details, principal, proofs or DB messages.
        if exc.sqlstate in ("42501", "P0001", "P0002", "P0003"):
            raise AdminDenied("administrator authority denied") from None
        raise AdminUnavailable("administrator transaction unavailable") from None


def _principal(principal):
    """Preserve exact verified issuer/full subject without coercion or truncation."""
    if (not isinstance(principal, dict) or set(principal) != {"issuer", "sub"}
            or principal["issuer"] != settings.OIDC_ISSUER
            or not isinstance(principal["sub"], str)
            or not 8 <= len(principal["sub"]) <= 255
            or any(ord(char) < 32 or ord(char) == 127 for char in principal["sub"])):
        raise AdminDenied("verified identity required")
    return principal["issuer"], principal["sub"]


def issue(principal, organization_id, program_id, origin, absolute_deadline):
    """Create one scope-bound digest row; keep its encrypted secret server-side."""
    iss, sub = _principal(principal)
    org, program = _uuid(organization_id), _uuid(program_id)
    now = int(time.time())
    if origin != settings.PRODUCT_ORIGIN or type(absolute_deadline) is not int:
        raise AdminDenied("exact identity origin required")
    expires = min(now + settings.PRODUCT_SESSION_SECONDS, absolute_deadline)
    if expires <= now:
        raise AdminDenied("identity expired")
    secret = secrets.token_hex(32)
    digest = hashlib.sha256(secret.encode("ascii")).hexdigest()
    sealed = Fernet(settings.TOKEN_FERNET_KEY).encrypt(secret.encode("ascii")).decode("ascii")
    with _database(ISSUER_ROLE) as connection:
        row = connection.execute(
            "SELECT sumlaude_auth.issue_school_admin_session(%s,%s,%s,%s::uuid,%s::uuid,%s,%s)",
            (iss, sub, bytes.fromhex(digest), org, program, origin,
             datetime.fromtimestamp(expires, timezone.utc))).fetchone()
        if not row or row[0] is not True:
            raise AdminDenied("administrator session denied")
    return {"digest": digest, "sealed_secret": sealed,
            "organization_id": org, "program_id": program,
            "origin": origin, "expires_at": expires}


def revoke(context):
    """Revoke the stored capability before logout/replacement; retry idempotently."""
    digest = context.get("digest") if isinstance(context, dict) else None
    if not isinstance(digest, str) or not _HEX.fullmatch(digest):
        raise AdminUnavailable("invalid administrator session state")
    with _database(ISSUER_ROLE) as connection:
        row = connection.execute(
            "SELECT sumlaude_auth.revoke_school_admin_session(%s)",
            (bytes.fromhex(digest),)).fetchone()
        if not row or type(row[0]) is not bool:
            raise AdminUnavailable("administrator revocation unconfirmed")


def _session(context, organization_id, program_id, origin):
    """Unseal and bind the server-held capability before the database recheck."""
    try:
        if (not isinstance(context, dict)
                or context["organization_id"] != organization_id
                or context["program_id"] != program_id
                or context["origin"] != origin or origin != settings.PRODUCT_ORIGIN
                or type(context["expires_at"]) is not int
                or int(time.time()) >= context["expires_at"]):
            raise AdminDenied("administrator session unavailable")
        secret = Fernet(settings.TOKEN_FERNET_KEY).decrypt(
            context["sealed_secret"].encode("ascii"), ttl=settings.PRODUCT_SESSION_SECONDS).decode("ascii")
        digest = context["digest"]
        if (not _HEX.fullmatch(secret) or not _HEX.fullmatch(digest)
                or not hmac.compare_digest(hashlib.sha256(secret.encode("ascii")).hexdigest(), digest)):
            raise AdminDenied("administrator session unavailable")
        return bytes.fromhex(digest)
    except (KeyError, TypeError, ValueError, UnicodeError, InvalidToken, AttributeError):
        raise AdminDenied("administrator session unavailable") from None


def _proof(action, actor, parts, key, nonce=None):
    """Use SQL110's existing HMAC format and stable create operation nonce."""
    seconds = str(int(time.time()))
    nonce = nonce or secrets.token_hex(16)
    message = "|".join(["v1", action, str(actor), *parts, seconds, nonce])
    signature = hmac.new(key, message.encode("utf-8"), hashlib.sha256).hexdigest()
    return ":".join(["v1", seconds, nonce, signature])


def _operation(action, actor, org, program, key):
    """Map the existing strict five-action contract to parameterized SQL110 calls."""
    name = action["action"]
    prefix = [actor, org, program]
    parts = [org, program]
    if name == "status":
        return ("SELECT public.sumlaude_curriculum_api_school_status(%s,%s::uuid,%s::uuid,%s)",
                prefix + [_proof(name, actor, parts, key)])
    if name == "create":
        body = json.dumps(action["changes"], ensure_ascii=False, separators=(",", ":"))
        parts += [action["editionId"], hashlib.sha256(body.encode("utf-8")).hexdigest()]
        proof = _proof(name, actor, parts, key, action["operationId"].replace("-", ""))
        return ("SELECT public.sumlaude_curriculum_api_create_overlay(%s,%s::uuid,%s::uuid,%s::uuid,%s::text,%s)",
                prefix + [action["editionId"], body, proof])
    if name == "publish":
        parts += [action["overlayId"], action["sourceSha256"],
                  hashlib.sha256(action["evidenceRef"].encode("utf-8")).hexdigest()]
        return ("SELECT public.sumlaude_curriculum_api_publish_overlay(%s,%s::uuid,%s::uuid,%s::uuid,%s,%s,%s)",
                prefix + [action["overlayId"], action["sourceSha256"], action["evidenceRef"],
                          _proof(name, actor, parts, key)])
    if name == "adopt":
        overlay = action.get("overlayId")
        parts += [action["editionId"], overlay or "-", action["operationId"]]
        return ("SELECT public.sumlaude_curriculum_api_adopt(%s,%s::uuid,%s::uuid,%s::uuid,%s::uuid,%s::uuid,%s)",
                prefix + [action["editionId"], overlay, action["operationId"],
                          _proof(name, actor, parts, key)])
    parts += [action["enrollmentId"], action["operationId"]]
    return ("SELECT public.sumlaude_curriculum_api_upgrade(%s,%s::uuid,%s::uuid,%s::uuid,%s::uuid,%s)",
            prefix + [action["enrollmentId"], action["operationId"],
                      _proof(name, actor, parts, key)])


# Section: Validate all trusted DB output before commit or browser disclosure.
def _status(value):
    """Allow only the S03 status projection, never internal user/key/session rows."""
    _fields(value, ("activeAdoption", "overlays"))
    active = value["activeAdoption"]
    if active is not None:
        _fields(active, ("adoptionId", "editionId", "overlayId", "effectiveFrom"))
        for field in ("adoptionId", "editionId"):
            _uuid(active[field])
        if active["overlayId"] is not None:
            _uuid(active["overlayId"])
        if active["effectiveFrom"] is not None:
            _text(active["effectiveFrom"], 1, 80)
            datetime.fromisoformat(active["effectiveFrom"].replace("Z", "+00:00"))
    if not isinstance(value["overlays"], list):
        raise AdminInputError("invalid overlays")
    for overlay in value["overlays"]:
        _fields(overlay, ("id", "editionId", "version", "status", "predecessorId",
                          "candidateSha256", "changes"))
        for field in ("id", "editionId"):
            _uuid(overlay[field])
        if overlay["predecessorId"] is not None:
            _uuid(overlay["predecessorId"])
        if (type(overlay["version"]) is not int or overlay["version"] < 1
                or overlay["status"] not in ("draft", "published")
                or not isinstance(overlay["candidateSha256"], str)
                or not _HEX.fullmatch(overlay["candidateSha256"])
                or not isinstance(overlay["changes"], list)):
            raise AdminInputError("invalid overlay")
        for change in overlay["changes"]:
            _fields(change, ("courseKey", "occurrenceKey", "action", "segmentKey",
                             "position", "lessonKey", "revisionKey", "explanation"))
            for field in ("courseKey", "occurrenceKey"):
                _text(change[field], 1, 100, _KEY)
            for field in ("lessonKey", "revisionKey"):
                if change[field] is not None:
                    _text(change[field], 1, 100, _KEY)
            if change["segmentKey"] is not None:
                _text(change["segmentKey"], 1, 80, _SEGMENT)
            if change["position"] is not None and (
                    type(change["position"]) is not int or change["position"] < 1):
                raise AdminInputError("invalid position")
            if change["action"] not in ("omit", "reorder", "add"):
                raise AdminInputError("invalid action")
            _text(change["explanation"], 8, 2000)
    if len(json.dumps(value).encode("utf-8")) > 1048576:
        raise AdminInputError("status exceeds bounded response")
    return value


def execute(principal, context, organization_id, program_id, origin, request):
    """Lock identity/session/current authority through operation, replay and commit."""
    iss, sub = _principal(principal)
    org, program = _uuid(organization_id), _uuid(program_id)
    digest = _session(context, org, program, origin)
    action = validate_request(request)
    key = settings.SCHOOL_ADMIN_ATTESTATION_KEY
    if not isinstance(key, bytes) or len(key) != 32:
        raise AdminUnavailable("dedicated attestation key required")
    lock_sql = "SELECT sumlaude_auth.lock_school_admin_session(%s,%s,%s,%s::uuid,%s::uuid,%s)"
    scope = (iss, sub, digest, org, program, origin)
    with _database(ADMIN_ROLE) as connection:
        locked = connection.execute(lock_sql, scope).fetchone()
        if not locked or type(locked[0]) is not int or not 1 <= locked[0] <= 2147483647:
            raise AdminDenied("administrator binding required")
        actor = locked[0]
        sql, parameters = _operation(action, actor, org, program, key)
        row = connection.execute(sql, parameters).fetchone()
        try:
            if not row or len(row) != 1:
                raise AdminInputError("invalid response")
            if action["action"] == "status":
                result = _status(row[0])
            else:
                identifier = _uuid(str(row[0]))
                name = action["action"]
                result = ({"adoptionId": identifier, "status": "explicitly_upgraded"}
                          if name == "upgrade" else
                          {"id": identifier, "status": {"create": "draft",
                           "publish": "published", "adopt": "active"}[name]})
        except (ValueError, TypeError, KeyError, RecursionError):
            raise AdminUnavailable("administrator response invalid") from None
        # Advisory/receipt locks can wait while time advances. Recheck the real
        # expiry AFTER the operation and before commit; failure rolls it back.
        if connection.execute(lock_sql, scope).fetchone() != (actor,):
            raise AdminDenied("administrator session changed")
    return result
