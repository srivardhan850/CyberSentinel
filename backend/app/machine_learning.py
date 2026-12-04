"""Compatibility import; implementation lives in detection.anomaly_detector."""
import sys
from .detection import anomaly_detector as _implementation
sys.modules[__name__] = _implementation
