"""Compatibility import; implementation lives in malware.static_analyzer."""
import sys
from .malware import static_analyzer as _implementation
sys.modules[__name__] = _implementation
