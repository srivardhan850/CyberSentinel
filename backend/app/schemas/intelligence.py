from datetime import datetime, timezone
from typing import Literal
from pydantic import BaseModel, Field, field_validator
Provider = Literal["local","virustotal","abuseipdb","otx","urlhaus"]
Kind = Literal["auto","ip","domain","hash","url"]

class Enrichment(BaseModel):
    value: str = Field(min_length=1,max_length=2048)
    kind: Kind = "auto"
    providers: list[Provider] = Field(default_factory=lambda:["local"],min_length=1,max_length=5)
    incident_id: int | None = Field(None,gt=0)



class FileReputation(BaseModel):
    providers: list[Provider] = Field(default_factory=lambda:["local","virustotal"],min_length=1,max_length=5)
    incident_id: int | None = Field(None,gt=0)



class IOCCreate(BaseModel):
    value: str = Field(min_length=1,max_length=2048)
    kind: Kind = "auto"
    source: str = Field(min_length=1,max_length=180)
    description: str = Field(min_length=3,max_length=2000)
    confidence: int | None = Field(None,ge=0,le=100)
    expires_at: datetime

    @field_validator("expires_at")
    @classmethod
    def future_utc(cls,value):
        if value.tzinfo is None:
            raise ValueError("Expiry must include a UTC offset.")
        value = value.astimezone(timezone.utc).replace(tzinfo=None)
        if value<=datetime.utcnow():
            raise ValueError("Expiry must be in the future.")
        return value
