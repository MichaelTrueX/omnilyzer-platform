"""File: services/identity/config/urls.py
Purpose: Existing confidential OIDC routes, exact CSRF-checked formative POST
    and signed-session Native lesson, stage-help and protected-media GETs.
    Adds flag-gated exact adult family and instructor read-only app routes
    and independently flag-gated cancellation and creation POSTs.
Related: services/identity/identity_bff/{views,formative}.py,
    services/identity/config/settings.py, Sumlaude S01 NGINX ingress,
    Sumlaude S03 PR #366 source-pinned student reveals.
"""
from django.urls import path, re_path
from identity_bff import views, formative, guardian, family_classroom

urlpatterns = [
    path("auth/login", views.login),
    path("auth/callback", views.callback),
    path("auth/session", views.session_state),
    path("auth/csrf", views.csrf),
    path("auth/age-choice", views.age_choice),
    path("auth/guardian", guardian.page),
    path("auth/guardian-script", guardian.script),
    path("auth/guardian-request", guardian.request_email),
    path("auth/guardian-confirm", guardian.confirm_email),
    path("auth/guardian-continue", views.guardian_continue),
    path("auth/refresh", views.refresh),
    path("auth/logout", views.logout),
    # Canonical same-page public lesson gate requires a signed, paired Native
    # context. The old app-host /api/valoria/context path remains unchanged.
    path("api/valoria/context", formative.canonical_context),
    # Exact adult classroom reads; S01 must route these paths to BFF before
    # generic /api/ forwarding and retain a separate release gate.
    path("api/valoria/family/children", family_classroom.guardian_children),
    re_path(r"^api/valoria/family/children/(?P<child_id>[1-9][0-9]{0,9})/progress\Z",
            family_classroom.guardian_progress),
    re_path(r"^api/valoria/family/children/(?P<child_id>[1-9][0-9]{0,9})/calendar\Z",
            family_classroom.guardian_calendar),
    re_path(r"^api/valoria/family/children/(?P<child_id>[1-9][0-9]{0,9})/assignments\Z",
            family_classroom.guardian_assignment_history),
    re_path(r"^api/valoria/family/children/(?P<child_id>[1-9][0-9]{0,9})/assignments/cancel\Z",
            family_classroom.guardian_assignment_cancel),
    re_path(r"^api/valoria/family/children/(?P<child_id>[1-9][0-9]{0,9})/assignments/create\Z",
            family_classroom.guardian_assignment_create),
    path("api/valoria/instructor/offerings", family_classroom.instructor_offerings),
    path("api/valoria/instructor/offerings/<uuid:offering_id>/native-summary",
         family_classroom.instructor_summary),
    path("api/valoria/instructor/offerings/<uuid:offering_id>/calendar",
         family_classroom.instructor_calendar),
    path("api/valoria/instructor/offerings/<uuid:offering_id>/assignments",
         family_classroom.instructor_assignment_history),
    path("api/valoria/instructor/offerings/<uuid:offering_id>/assignments/cancel",
         family_classroom.instructor_assignment_cancel),
    path("api/valoria/instructor/offerings/<uuid:offering_id>/assignments/create",
         family_classroom.instructor_assignment_create),
    # Math/Science progress is routed here by the exact NGINX override, never directly to Native.
    path("api/valoria/learning/courses/<uuid:course_id>/formative/<slug:lesson_id>/progress",
         formative.formative_progress),
    # Exact learner-stage, help, and media GETs must all pass the verified
    # Django/S03 session pair before Native receives them. S01 must route the
    # same four paths to BFF before generic /api/ forwarding.
    path("api/valoria/learning/courses/<uuid:course_id>/formative/<slug:lesson_id>",
         formative.formative_lesson),
    path("api/valoria/learning/courses/<uuid:course_id>/formative/<slug:lesson_id>/help/<slug:stage_id>",
         formative.formative_help),
    path("api/valoria/learning/courses/<uuid:course_id>/formative/<slug:lesson_id>/reveals",
         formative.formative_reveals),
    path("api/valoria/learning/courses/<uuid:course_id>/formative/<slug:lesson_id>/reveals/<slug:asset_id>",
         formative.formative_reveal_asset),
]
