from datetime import datetime,timezone,timedelta
from pydantic import Field,field_validator
from .incidents import CaseInput


class EvidenceCollection(CaseInput):
    source: str=Field(min_length=3,max_length=1000)
    collected_at: datetime
    expected_case_version: int=Field(ge=1)
    expected_sha256: str | None=Field(None,pattern=r"^[a-fA-F0-9]{64}$")

    @field_validator("collected_at")
    @classmethod
    def timezone_required(cls,value):
        if value.tzinfo is None or value>datetime.now(timezone.utc)+timedelta(minutes=5):
            raise ValueError("Provide a collection time with UTC offset that is not in the future.")
        return value.astimezone(timezone.utc).replace(tzinfo=None)


class EvidenceMutation(CaseInput):
    expected_version: int=Field(ge=1)


class EvidenceNoteRequest(EvidenceMutation):
    content: str=Field(min_length=3,max_length=10000)


class CustodyTransfer(EvidenceMutation):
    recipient_id: int=Field(gt=0)
    reason: str=Field(min_length=3,max_length=2000)
