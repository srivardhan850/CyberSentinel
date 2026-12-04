"""Compatibility import; implementation lives in schemas.events."""
import sys
from .schemas import events as _implementation
sys.modules[__name__] = _implementation
