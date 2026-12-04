from typing import Literal
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

Stage = Literal["new","triage","investigating","confirmed","false_positive","containment","recovery","closed"]


class CaseInput(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

class IncidentRequest(CaseInput):
    title: str = Field(min_length=3, max_length=180)
    severity: str = Field(pattern="^(low|medium|high|critical)$")
    description: str = Field(min_length=3, max_length=5000)
    finding_ids: list[int] = Field(default_factory=list,max_length=100)
    assigned_analyst_id: int | None = Field(None,gt=0)


class CorrelationRequest(CaseInput):
    finding_ids: list[int] = Field(default_factory=list, max_length=100)
    create_incident: bool = True


class TransitionRequest(CaseInput):
    status: Stage
    expected_version: int = Field(ge=1)
    reason: str = Field(min_length=3,max_length=5000)
    recovery_summary: str | None = Field(None,min_length=3,max_length=10000)
    closure_summary: str | None = Field(None,min_length=3,max_length=10000)
    lessons_learned: str | None = Field(None,min_length=3,max_length=10000)


class NoteRequest(CaseInput):
    expected_version: int = Field(ge=1)
    content: str = Field(min_length=3,max_length=10000)


class EvidenceRequest(CaseInput):
    expected_version: int = Field(ge=1)
    kind: Literal["finding","event","file","external"]
    reference_id: int | None = Field(None,gt=0)
    reference: str | None = Field(None,min_length=1,max_length=2048)
    label: str = Field(min_length=3,max_length=200)
    sha256: str | None = Field(None,pattern=r"^[a-fA-F0-9]{64}$")

    @model_validator(mode="after")
    def reference_shape(self):
        if self.kind=="external" and (self.reference is None or self.reference_id is not None):
            raise ValueError("External evidence requires a reference, without an internal record ID.")
        if self.kind!="external" and (self.reference_id is None or self.reference is not None or self.sha256 is not None):
            raise ValueError("Internal evidence requires a record ID; its reference and integrity identifier are derived by the server.")
        return self


class MetadataRequest(CaseInput):
    expected_version: int = Field(ge=1)
    title: str | None = Field(None,min_length=3,max_length=180)
    severity: Literal["low","medium","high","critical"] | None = None
    description: str | None = Field(None,min_length=3,max_length=5000)

    @model_validator(mode="after")
    def changes_present(self):
        if not any(getattr(self,key) is not None for key in ("title","severity","description")):
            raise ValueError("Provide at least one metadata change.")
        return self
