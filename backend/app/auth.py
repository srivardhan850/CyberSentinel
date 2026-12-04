"""Compatibility exports; use security.auth and api.auth in new code."""
from .security.auth import *
from .schemas.auth import Login, UserCreate, UserUpdate
from .api.auth import router
