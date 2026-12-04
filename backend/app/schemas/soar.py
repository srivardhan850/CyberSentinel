from typing import Literal
from pydantic import Field,model_validator
from .incidents import CaseInput

Action=Literal["escalate","preserve_evidence","contain_indicator","isolate_host","notify_analyst","verify_evidence"]


class StepDefinition(CaseInput):
    action: Action
    target: str=Field(default="incident assets",min_length=1,max_length=255)
    max_attempts: int=Field(default=2,ge=1,le=3)
    retry_delay_seconds: int=Field(default=5,ge=0,le=30)
    severities: list[Literal["low","medium","high","critical"]]=Field(default_factory=lambda:["low","medium","high","critical"],min_length=1,max_length=4)


class PlaybookDefinition(CaseInput):
    name: str=Field(pattern=r"^[a-z][a-z0-9_]{2,63}$")
    version: int=Field(ge=1)
    steps: list[StepDefinition]=Field(min_length=1,max_length=20)


class RunRequest(CaseInput):
    incident_id: int=Field(gt=0)
    playbook_id: int=Field(gt=0)
    dry_run: bool=True
    reason: str=Field(min_length=3,max_length=2000)
    idempotency_key: str=Field(min_length=8,max_length=64,pattern=r"^[A-Za-z0-9_-]+$")
    evidence_id: str | None=Field(None,pattern=r"^[a-f0-9]{32}$")


class RunMutation(CaseInput):
    expected_revision: int=Field(ge=1)


class ApprovalRequest(RunMutation):
    decision: Literal["approve","reject"]="approve"
    reason: str=Field(min_length=3,max_length=2000)


class CancelRequest(RunMutation):
    reason: str=Field(min_length=3,max_length=2000)
