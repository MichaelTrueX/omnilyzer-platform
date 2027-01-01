"""File: services/identity/identity_bff/family_classroom.py
Purpose: Adult family/classroom reads and strictly gated assignment writes using the existing
    confidential identity and Native session pair. Native exclusively decides
    guardian linkage, instructor assignment, permissible projections and
    permission to create or cancel an independently approved Native assignment.
Related: config/{settings,urls}.py, identity_bff/{formative,views}.py,
    tests/test_family_classroom.py, S01 exact app ingress, S03 Native API.
No new token, cookie, role, generic proxy or canonical public route.
Each assignment write requires its own explicitly enabled POST release flag
in addition to the existing family and history gates. Reads cannot grant authority.
"""
import json
import re
from datetime import date

from django.conf import settings
from django.core.exceptions import RequestDataTooBig

from . import formative

# Section: Fixed Native paths and ID formats. No browser-supplied upstream
# destination, user claim, permission, query or header may cross the BFF.
_CHILDREN = "/api/valoria/family/children"
_OFFERINGS = "/api/valoria/instructor/offerings"
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\Z")
_CHILD_ID = re.compile(r"[1-9][0-9]{0,9}\Z")
_MAX_CHILD_ID = 2147483647
_OPERATION_ID = re.compile(
    r"[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\Z")
# Writes contain at most the two opaque UUIDs, known lesson and civil date.
_ASSIGNMENT_REQUEST_LIMIT = 1024
# Section: Reuse the two source-bound noncredit lessons; the authoritative
# Native resolver owns release/adoption, current role and calendar eligibility.
_LESSONS = {"square-root-function": "Square root function",
            "why-earth-supports-life": "Why Earth supports life"}
_ASSIGNMENT_COMMON_FIELDS = frozenset((
    "authorityId", "learnerUserId", "courseLabel", "lessonId", "lessonTitle",
))
_OPTION_FIELDS = _ASSIGNMENT_COMMON_FIELDS | {"eligibleDates"}
_ASSIGNMENT_FIELDS = _ASSIGNMENT_COMMON_FIELDS | {
    "assignmentId", "dueOn", "status", "canCancel",
}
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


def _valid_civil_date(value):
    """Require one real canonical Gregorian YYYY-MM-DD date, not a timestamp."""
    if not isinstance(value, str) or len(value) != 10:
        return False
    try:
        return date.fromisoformat(value).isoformat() == value
    except ValueError:
        return False


def _valid_assignment_common(row, fields, kind, resource, identities):
    """Bind an option/item to its selected child and one consistent authority."""
    if not isinstance(row, dict) or set(row) != fields:
        return False
    authority = row["authorityId"]
    learner = row["learnerUserId"]
    label = row["courseLabel"]
    lesson = row["lessonId"]
    if (not isinstance(authority, str) or not _UUID.fullmatch(authority)
            or type(learner) is not int or not 0 < learner <= _MAX_CHILD_ID
            or (kind == "guardian" and learner != resource)
            or not isinstance(label, str) or label.strip() != label or not 0 < len(label) <= 200
            or not isinstance(lesson, str) or lesson not in _LESSONS
            or row["lessonTitle"] != _LESSONS[lesson]):
        return False
    identity = (learner, label)
    if identities.get(authority, identity) != identity:
        return False
    identities[authority] = identity
    return True


def _valid_assignment_history(payload, kind, resource):
    """Validate the bounded, scope-bound Native projection and its gated controls.

    The BFF checks exact public fields and active release flags only. Native
    owns the current write authority, eligible calendar dates and persistence.
    """
    allow_create = getattr(settings, "FAMILY_ASSIGNMENT_CREATE_BFF_ENABLED", False)
    allow_cancel = getattr(settings, "FAMILY_ASSIGNMENT_CANCEL_BFF_ENABLED", False)
    if set(payload) != {"scope", "source", "officialGrades", "options", "assignments"}:
        return False
    if (not isinstance(payload["scope"], dict)
            or (kind == "guardian" and type(payload["scope"].get("childUserId")) is not int)
            or payload["scope"] != ({"kind": kind, "childUserId": resource} if kind == "guardian"
                            else {"kind": kind, "offeringId": resource})
            or payload["source"] != "native-noncredit-formative-assignment"
            or payload["officialGrades"] is not False
            or not isinstance(payload["options"], list) or len(payload["options"]) > 100
            or (not allow_create and payload["options"] != [])
            or not isinstance(payload["assignments"], list) or len(payload["assignments"]) > 200):
        return False
    identities = {}
    seen_options = set()
    for row in payload["options"]:
        if not _valid_assignment_common(row, _OPTION_FIELDS, kind, resource, identities):
            return False
        dates = row["eligibleDates"]
        key = (row["authorityId"], row["lessonId"])
        if (key in seen_options or not isinstance(dates, list) or not 1 <= len(dates) <= 40
                or not all(_valid_civil_date(due) for due in dates)
                or any(left >= right for left, right in zip(dates, dates[1:]))):
            return False
        seen_options.add(key)
    seen = set()
    for row in payload["assignments"]:
        if not _valid_assignment_common(row, _ASSIGNMENT_FIELDS, kind, resource, identities):
            return False
        assignment = row["assignmentId"]
        if (not isinstance(assignment, str) or not _UUID.fullmatch(assignment)
                or assignment in seen or not _valid_civil_date(row["dueOn"])
                or row["status"] not in ("active", "cancelled")
                or type(row["canCancel"]) is not bool
                or (row["canCancel"] and (not allow_cancel or row["status"] != "active"))):
            return False
        seen.add(assignment)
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


def _history_disabled(request):
    """Distinguish flag-off from upstream authorization or missing resources."""
    if getattr(request, "sumlaude_origin", None) != settings.PRODUCT_ORIGIN:
        return _deny(404)
    return formative._private_get_response(
        (404, {"code": "SUM_ASSIGNMENT_HISTORY_DISABLED"}, "application/json"))


def guardian_assignment_history(request, child_id):
    """Read history and separately enabled controls for the selected guardian child."""
    if not _CHILD_ID.fullmatch(child_id) or int(child_id) > _MAX_CHILD_ID:
        return _deny(404)
    if not getattr(settings, "FAMILY_ASSIGNMENT_HISTORY_BFF_ENABLED", False):
        return _history_disabled(request)
    return _read(request, _CHILDREN + "/" + child_id + "/assignments",
                 validate=lambda data: _valid_assignment_history(data, "guardian", int(child_id)))


def instructor_assignment_history(request, offering_id):
    """Read history and separately enabled controls for the selected Native offering."""
    selected = str(offering_id)
    if not _UUID.fullmatch(selected):
        return _deny(404)
    if not getattr(settings, "FAMILY_ASSIGNMENT_HISTORY_BFF_ENABLED", False):
        return _history_disabled(request)
    return _read(request, _OFFERINGS + "/" + selected + "/assignments",
                 validate=lambda data: _valid_assignment_history(data, "instructor", selected))


def _valid_assignment_command(command, kind):
    """Accept only the selected write's exact, structurally valid public command."""
    if (not isinstance(command, dict) or command.get("kind") != kind
            or not isinstance(command.get("operationId"), str)
            or not _OPERATION_ID.fullmatch(command["operationId"])):
        return False
    if kind == "cancel":
        return (set(command) == {"kind", "assignmentId", "operationId"}
                and isinstance(command["assignmentId"], str)
                and bool(_UUID.fullmatch(command["assignmentId"])))
    if kind == "create":
        return (set(command) == {"kind", "authorityId", "lessonId", "dueOn", "operationId"}
                and isinstance(command["authorityId"], str)
                and bool(_UUID.fullmatch(command["authorityId"]))
                and isinstance(command["lessonId"], str) and command["lessonId"] in _LESSONS
                and _valid_civil_date(command["dueOn"]))
    return False


def _valid_assignment_receipt(result, command):
    """Require an exact Native success receipt for the selected assignment write."""
    if command["kind"] == "cancel":
        return result == {"assignmentId": command["assignmentId"], "status": "cancelled"}
    return (set(result) == {"assignmentId", "status"}
            and isinstance(result["assignmentId"], str) and bool(_UUID.fullmatch(result["assignmentId"]))
            and result["status"] == "active")


def _assignment_write(request, path, *, kind, enabled):
    """Forward one exact adult assignment write to the existing Native CSRF path.

    ExactOriginMiddleware and session-backed Django CsrfViewMiddleware run
    before this view. The existing Native transport obtains a separate
    session-bound CSRF challenge; it never forwards browser identity claims.
    Native remains the sole authority and owns the atomic write and receipt.
    """
    if (getattr(request, "sumlaude_origin", None) != settings.PRODUCT_ORIGIN
            or request.path_info != path
            or not settings.FAMILY_CLASSROOM_BFF_ENABLED
            or not getattr(settings, "FAMILY_ASSIGNMENT_HISTORY_BFF_ENABLED", False)
            or not enabled):
        return _deny(404)
    if request.method != "POST":
        response = _deny(405)
        response["Allow"] = "POST"
        return response
    if request.META.get("QUERY_STRING", ""):
        return _deny(400)
    cookie = formative._paired_product_cookie(request)
    if cookie is None or request.session.get("age_choice") != "adult":
        return _deny(401)
    csrf = request.META.get("HTTP_X_CSRFTOKEN", "")
    if not isinstance(csrf, str) or not csrf:
        return _deny(403)
    if request.content_type != "application/json":
        return _deny(415)
    try:
        # Avoid buffering a body known to exceed this narrowly bounded command.
        declared = request.META.get("CONTENT_LENGTH")
        if declared and int(declared) > _ASSIGNMENT_REQUEST_LIMIT:
            return _deny(413)
        content = request.body
        if len(content) > _ASSIGNMENT_REQUEST_LIMIT:
            return _deny(413)
        command = json.loads(content.decode("utf-8"),
                             object_pairs_hook=formative._unique_json_object)
    except RequestDataTooBig:
        return _deny(413)
    except (ValueError, TypeError, RecursionError):
        return _deny(400)
    if not _valid_assignment_command(command, kind):
        return _deny(400)

    # Serialize only the validated command, not browser-supplied bytes. No
    # actor, role, release, eligibility or URL claims cross the BFF.
    body = json.dumps(command, ensure_ascii=True, separators=(",", ":")).encode("ascii")
    try:
        forwarded = formative._forward_native(path, body, cookie, csrf, strict_json=True)
        if forwarded is None:
            return _deny(503)
        status, result = forwarded
    except (ValueError, TypeError, RecursionError):
        return _deny(503)
    if status not in formative._NATIVE_STATUSES or not isinstance(result, dict):
        return _deny(503)
    if status != 200:
        return _deny(status)
    if not _valid_assignment_receipt(result, command):
        return _deny(503)
    return formative._private_get_response((200, result, "application/json"))


def guardian_assignment_cancel(request, child_id):
    """Cancel one assignment only in the exact selected guardian child scope."""
    if not _CHILD_ID.fullmatch(child_id) or int(child_id) > _MAX_CHILD_ID:
        return _deny(404)
    return _assignment_write(request, _CHILDREN + "/" + child_id + "/assignments/cancel",
        kind="cancel", enabled=getattr(settings, "FAMILY_ASSIGNMENT_CANCEL_BFF_ENABLED", False))


def instructor_assignment_cancel(request, offering_id):
    """Cancel one assignment only in the exact selected instructor offering."""
    selected = str(offering_id)
    if not _UUID.fullmatch(selected):
        return _deny(404)
    return _assignment_write(request, _OFFERINGS + "/" + selected + "/assignments/cancel",
        kind="cancel", enabled=getattr(settings, "FAMILY_ASSIGNMENT_CANCEL_BFF_ENABLED", False))


def guardian_assignment_create(request, child_id):
    """Create one assignment only in the exact selected guardian child scope."""
    if not _CHILD_ID.fullmatch(child_id) or int(child_id) > _MAX_CHILD_ID:
        return _deny(404)
    return _assignment_write(request, _CHILDREN + "/" + child_id + "/assignments/create",
        kind="create", enabled=getattr(settings, "FAMILY_ASSIGNMENT_CREATE_BFF_ENABLED", False))


def instructor_assignment_create(request, offering_id):
    """Create one assignment only in the exact selected instructor offering."""
    selected = str(offering_id)
    if not _UUID.fullmatch(selected):
        return _deny(404)
    return _assignment_write(request, _OFFERINGS + "/" + selected + "/assignments/create",
        kind="create", enabled=getattr(settings, "FAMILY_ASSIGNMENT_CREATE_BFF_ENABLED", False))
