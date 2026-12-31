"""File: services/identity/identity_bff/family_classroom.py
Purpose: Read-only adult family/classroom paths using the existing
    confidential identity and Native session pair. Native exclusively decides
    guardian linkage, instructor assignment and permissible projections.
Related: config/{settings,urls}.py, identity_bff/{formative,views}.py,
    tests/test_family_classroom.py, S01 exact app ingress, S03 Native API.
No new token, cookie, role, write, generic proxy or canonical public route.
"""
import json
import re

from django.conf import settings

from . import formative

# Section: Fixed Native paths and ID formats. No browser-supplied upstream
# destination, user claim, permission, query or header may cross the BFF.
_CHILDREN = "/api/valoria/family/children"
_OFFERINGS = "/api/valoria/instructor/offerings"
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\Z")
_CHILD_ID = re.compile(r"[1-9][0-9]{0,9}\Z")
_MAX_CHILD_ID = 2147483647
_OFFERING_FIELDS = frozenset((
    "offeringId", "offeringName", "cohortName", "programmeName", "courseName",
))


def _deny(status):
    """Use the same private response boundary for all endpoint denials."""
    return formative._private_get_response(
        (status, {"error": "classroom unavailable"}, "application/json"))


def _valid_offerings(payload):
    """Accept only the bounded, assignment-scoped offering label contract."""
    if set(payload) != {"offerings"}:
        return False
    offerings = payload["offerings"]
    if not isinstance(offerings, list) or len(offerings) > 100:
        return False
    seen = set()
    for offering in offerings:
        if not isinstance(offering, dict) or set(offering) != _OFFERING_FIELDS:
            return False
        offering_id = offering["offeringId"]
        if (not isinstance(offering_id, str) or not _UUID.fullmatch(offering_id)
                or offering_id in seen):
            return False
        if any(not isinstance(offering[field], str) or
               not 1 <= len(offering[field]) <= 200
               for field in _OFFERING_FIELDS - {"offeringId"}):
            return False
        seen.add(offering_id)
    return True


def _read(request, path, *, validate=None):
    """Authorize an exact enabled adult app GET and forward its paired cookie.

    Existing fixed-loopback transport rejects unexpected MIME, HTTP status,
    oversized bodies and non-object JSON. Native and its UI own the evolving
    progress/summary projections; only the separate offering list has a
    fixed additional BFF allowlist. Upstream failures disclose no internals.
    """
    if (not settings.FAMILY_CLASSROOM_BFF_ENABLED
            or getattr(request, "sumlaude_origin", None) != settings.PRODUCT_ORIGIN
            or request.path_info != path):
        return _deny(404)
    if request.method != "GET":
        response = _deny(405)
        response["Allow"] = "GET"
        return response
    if request.META.get("QUERY_STRING", ""):
        return _deny(400)
    cookie = formative._paired_product_cookie(request)
    if (cookie is None or (settings.REQUIRE_GTM_ADULT_CHOICE
            and request.session.get("age_choice") != "adult")):
        return _deny(401)
    try:
        forwarded = formative._forward_native_get(path, cookie)
        if forwarded is None:
            return _deny(503)
        status, payload, media_type = forwarded
        if (status not in formative._NATIVE_STATUSES
                or media_type != "application/json" or not isinstance(payload, dict)):
            return _deny(503)
        if status != 200:
            return _deny(status)
        # JSON must remain interoperable; do not pass non-finite numbers or
        # recursive/malformed objects through to the browser.
        json.dumps(payload, allow_nan=False)
        if validate is not None and not validate(payload):
            return _deny(503)
        return formative._private_get_response(forwarded)
    except (ValueError, TypeError, RecursionError):
        return _deny(503)


def guardian_children(request):
    """List only children that Native links to the active adult guardian."""
    return _read(request, _CHILDREN)


def guardian_progress(request, child_id):
    """Read Native-authorized progress for one positively addressed child."""
    if not _CHILD_ID.fullmatch(child_id) or int(child_id) > _MAX_CHILD_ID:
        return _deny(404)
    return _read(request, _CHILDREN + "/" + child_id + "/progress")


def instructor_offerings(request):
    """List only offering IDs/labels that Native assigns to this instructor."""
    return _read(request, _OFFERINGS, validate=_valid_offerings)


def instructor_summary(request, offering_id):
    """Read one Native-authorized instructor offering summary, not a roster."""
    selected = str(offering_id)
    if not _UUID.fullmatch(selected):
        return _deny(404)
    return _read(request, _OFFERINGS + "/" + selected + "/native-summary")


def guardian_calendar(request, child_id):
    """Read an individually granted child's pinned calendar through Native."""
    if not _CHILD_ID.fullmatch(child_id) or int(child_id) > _MAX_CHILD_ID:
        return _deny(404)
    return _read(request, _CHILDREN + "/" + child_id + "/calendar")


def instructor_calendar(request, offering_id):
    """Read calendars for eligible enrolments in an assigned offering."""
    selected = str(offering_id)
    if not _UUID.fullmatch(selected):
        return _deny(404)
    return _read(request, _OFFERINGS + "/" + selected + "/calendar")
