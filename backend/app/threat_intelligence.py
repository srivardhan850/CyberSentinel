"""Compatibility import; implementation lives in intelligence.reputation."""
import sys
from .intelligence import reputation as _implementation
sys.modules[__name__] = _implementation
