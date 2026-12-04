"""Compatibility import; implementation lives in detection.rule_engine."""
import sys
from .detection import rule_engine as _implementation
sys.modules[__name__] = _implementation
