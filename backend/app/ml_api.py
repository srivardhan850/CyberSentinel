"""Compatibility import; implementation lives in api.ml."""
import sys
from .api import ml as _implementation
sys.modules[__name__] = _implementation
