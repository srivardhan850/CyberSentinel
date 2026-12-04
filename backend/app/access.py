"""Compatibility import; implementation lives in api.access."""
import sys
from .api import access as _implementation
sys.modules[__name__] = _implementation
