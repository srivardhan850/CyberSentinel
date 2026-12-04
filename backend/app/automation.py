"""Compatibility import; implementation lives in soar.simulator."""
import sys
from .soar import simulator as _implementation
sys.modules[__name__] = _implementation
