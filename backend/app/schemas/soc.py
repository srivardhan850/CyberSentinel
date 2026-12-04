from typing import Literal
from pydantic import Field
from .incidents import CaseInput

AlertState=Literal["new","triage","investigating","resolved","false_positive"]


class AlertReviewRequest(CaseInput):
    expected_version: int=Field(ge=1)
    status: AlertState
    confidence: int | None=Field(None,ge=0,le=100)
    reason: str=Field(min_length=3,max_length=2000)


class WazuhCorrelationRequest(CaseInput):
    alert_ids: list[int]=Field(min_length=2,max_length=100)
    create_incidents: bool=False
