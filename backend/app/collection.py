"""Compatibility exports for Windows ingestion."""
from .collectors.windows import ingest
from .api.collection import router, collect_windows, events
