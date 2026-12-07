"""File: services/identity/config/school_admin_dev_settings.py
Purpose: Explicit nonroot truexdevelopment-only admin pilot settings entrypoint.
Related: config/settings.py, config/school_admin_dev_urls.py,
    identity_bff/views.py, tests/test_school_admin_dev.py.
Do not use this module for a production service or a public listener.
"""
import os

# Section: Fail closed if a production process imports this DEV module.
if os.environ.get("DJANGO_SETTINGS_MODULE") != __name__:
    raise RuntimeError("explicit private DEV settings entrypoint required")

# Shared settings perform the exact host, issuer, route and database checks.
from .settings import *  # noqa: F403,F401
