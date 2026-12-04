"""Compatibility import; implementation lives in api.intelligence."""
import sys
from .api import intelligence as _implementation
sys.modules[__name__] = _implementation
