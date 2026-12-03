"""File: services/identity/identity_bff/school_admin_views.py
Purpose: Same-origin, session-CSRF-protected school administrator activation and
    curriculum requests through the existing confidential Python OIDC BFF.
Related: school_admin.py, views.py, config/{settings,urls}.py,
    ops/school_admin_sessions.sql.review, tests/test_school_admin.py.
"""
import time

from django.conf import settings
from django.contrib.sessions.backends.base import UpdateError
from django.db import DatabaseError
from django.http import JsonResponse
from django.middleware.csrf import rotate_token
from django.views.decorators.cache import never_cache
from django.views.decorators.http import require_POST

from . import issuer, oidc, school_admin, views

# Section: Browser responses contain results only, never identity/capability data.
def _failure(status):
    """Return one non-sensitive error shape with no database or token details."""
    return JsonResponse({"error": "school administration unavailable"}, status=status)


def _principal(request):
    """Use the locked existing OIDC identity without requiring learner admission."""
    if (not settings.SCHOOL_ADMIN_ENABLED
            or request.sumlaude_origin != settings.PRODUCT_ORIGIN):
        return None
    return views._identity_active(request)


# Section: Activation requires current provider verification and actual school role.
@never_cache
@require_POST
@school_admin.identity_session_lock
def activate(request):
    """Create a short-lived school capability after exact session CSRF validation."""
    if not settings.SCHOOL_ADMIN_ENABLED:
        return _failure(404)
    principal = _principal(request)
    if not principal:
        return _failure(403)
    try:
        payload = school_admin.read_json(request)
        school_admin._fields(payload, ("organizationId", "programId"))
        org = school_admin._uuid(payload["organizationId"])
        program = school_admin._uuid(payload["programId"])
    except school_admin.AdminInputError:
        return _failure(400)
    try:
        # Existing Keycloak client and full-subject verification, not a new login
        # authority or a school role taken from untrusted provider/browser claims.
        old = oidc.unseal(request.session["sealed_tokens"])
        new = oidc.refresh(old["refresh_token"])
        if not new.get("refresh_token"):
            new["refresh_token"] = old["refresh_token"]
        verified = oidc.verify_id(new["id_token"], new["access_token"],
                                  previous_sub=principal["sub"])
        if verified != principal:
            raise oidc.IdentityError("changed identity")
        sealed, deadline = oidc.seal(new), oidc.deadline(new)
    except (oidc.IdentityError, KeyError, ValueError, TypeError):
        # A rejected refresh or changed identity invalidates existing admin
        # authority too, matching the established BFF refresh failure contract.
        try:
            views._revoke_existing(request)
        except issuer.AdmissionError:
            return _failure(503)
        request.session.flush()
        return views._clear_product_cookie(_failure(401))
    try:
        # Preserve a successfully rotated provider refresh token even if the
        # subsequent school authorization or product database call is denied.
        request.session.update({"sealed_tokens": sealed, "oauth_deadline": deadline,
                                "last_seen": int(time.time())})
        request.session.save()
    except (DatabaseError, UpdateError):
        return _failure(503)
    try:
        previous = request.session.get(school_admin.SESSION_KEY)
        if previous is not None:
            school_admin.revoke(previous)
            request.session.pop(school_admin.SESSION_KEY, None)
        context = school_admin.issue(
            principal, org, program, request.sumlaude_origin,
            request.session["absolute_deadline"])
    except school_admin.AdminUnavailable:
        return _failure(503)
    except (school_admin.AdminDenied, KeyError, ValueError, TypeError):
        return _failure(403)
    try:
        # The decorator holds the old Django row lock through rotation/save.
        # Concurrent logout/replacement reloads current state after that lock.
        request.session.cycle_key()
        request.session.update({
            school_admin.SESSION_KEY: context,
            "sealed_tokens": sealed, "oauth_deadline": deadline,
            "last_seen": int(time.time()),
        })
        rotate_token(request)
        request.session.set_expiry(settings.IDENTITY_IDLE_SECONDS)
        request.session.save()
    except (DatabaseError, UpdateError):
        try:
            school_admin.revoke(context)
        except school_admin.AdminError:
            # The encrypted secret is never returned; DB expiry also bounds
            # an unrevokable row. Do not report activation or deliver a cookie.
            pass
        return views._unpaired_session_response()
    return JsonResponse({"schoolAdmin": True, "csrfResetRequired": True,
                         "expiresAt": context["expires_at"]})


# Section: One fixed route supplies resource selectors, never authorization.
@never_cache
@require_POST
@school_admin.identity_session_lock
def curriculum(request, organization_id, program_id):
    """Run a fixed action with identity/session/school locks through SQL commit."""
    if not settings.SCHOOL_ADMIN_ENABLED:
        return _failure(404)
    principal = _principal(request)
    if not principal:
        return _failure(403)
    try:
        payload = school_admin.read_json(request)
        result = school_admin.execute(
            principal, request.session.get(school_admin.SESSION_KEY),
            str(organization_id), str(program_id), request.sumlaude_origin, payload)
    except school_admin.AdminInputError:
        return _failure(400)
    except school_admin.AdminDenied:
        return _failure(403)
    except school_admin.AdminUnavailable:
        return _failure(503)
    return JsonResponse(result)
