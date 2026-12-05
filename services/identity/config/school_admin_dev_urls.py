"""File: services/identity/config/school_admin_dev_urls.py
Purpose: Mount only the approved private DEV administrator authentication/API.
Related: config/school_admin_dev_settings.py, config/settings.py,
    identity_bff/{views,school_admin_views}.py.
No learner issuance/refresh, guardian email, formative or generic Native API.
"""
from django.urls import path
from identity_bff import views, school_admin_views

# Section: Reuse the exact confidential OIDC, CSRF and admin endpoints.
urlpatterns = [
    path("auth/login", views.login),
    path("auth/callback", views.callback),
    path("auth/session", views.session_state),
    path("auth/csrf", views.csrf),
    path("auth/logout", views.logout),
    path("auth/school-admin", school_admin_views.activate),
    path("api/valoria/school-admin/organizations/<uuid:organization_id>/programs/<uuid:program_id>/curriculum",
         school_admin_views.curriculum),
]
