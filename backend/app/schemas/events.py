"""Shared Windows Security wire format for ingestion, rules and ML."""
import json
from datetime import datetime, timezone
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, field_validator

EVENT_ACTIONS = {4624: "login_success", 4625: "login_failed", 4688: "process_created",
                 4720: "account_created", 4698: "scheduled_task_created", 1102: "audit_log_cleared"}


class WindowsEvent(BaseModel):
    model_config = ConfigDict(extra="forbid")
    event_id: Literal[4624, 4625, 4688, 4720, 4698, 1102]
    record_id: int = Field(gt=0)
    timestamp: datetime
    host: str = Field(min_length=1, max_length=255, pattern=r"^[\w.-]+$")
    data: dict[str, str] = Field(default_factory=dict, max_length=64)

    @field_validator("timestamp")
    @classmethod
    def utc_time(cls, value):
        if value.tzinfo is None:
            raise ValueError("timestamp must include its UTC offset")
        return value.astimezone(timezone.utc)

    @field_validator("data")
    @classmethod
    def bounded_data(cls, value):
        if any(len(k) > 128 or len(v) > 8192 for k, v in value.items()):
            raise ValueError("event field exceeds the supported length")
        if len(json.dumps(value)) > 32768:
            raise ValueError("event data exceeds 32 KB")
        return value

    def wire(self):
        return {"source": "windows_security", **self.model_dump(mode="json")}


class WindowsBatch(BaseModel):
    model_config = ConfigDict(extra="forbid")
    stream_id: UUID
    events: list[WindowsEvent] = Field(min_length=1, max_length=100)
