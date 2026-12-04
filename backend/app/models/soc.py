from datetime import datetime
from sqlalchemy import String,Text,DateTime,ForeignKey,UniqueConstraint
from sqlalchemy.orm import Mapped,mapped_column
from ..database import Base


class NormalizedLogEvent(Base):
    __tablename__="normalized_log_events"
    id: Mapped[int]=mapped_column(primary_key=True)
    source: Mapped[str]=mapped_column(String(64),index=True)
    origin: Mapped[str]=mapped_column(String(32))
    host: Mapped[str | None]=mapped_column(String(255),nullable=True,index=True)
    event_id: Mapped[int | None]=mapped_column(nullable=True)
    event_time: Mapped[datetime | None]=mapped_column(DateTime,nullable=True,index=True)
    received_at: Mapped[datetime]=mapped_column(DateTime,default=datetime.utcnow)
    source_ip: Mapped[str | None]=mapped_column(String(64),nullable=True,index=True)
    action: Mapped[str | None]=mapped_column(String(128),nullable=True)
    username: Mapped[str | None]=mapped_column(String(255),nullable=True)
    raw_text: Mapped[str]=mapped_column(Text)
    normalized_json: Mapped[str]=mapped_column(Text)
    ingested_by: Mapped[int]=mapped_column(ForeignKey("users.id"))


class FindingOrigin(Base):
    __tablename__="finding_origins"
    finding_id: Mapped[int]=mapped_column(ForeignKey("findings.id"),primary_key=True)
    source: Mapped[str]=mapped_column(String(32))
    category: Mapped[str]=mapped_column(String(32))


class AlertReview(Base):
    __tablename__="alert_reviews"
    finding_id: Mapped[int]=mapped_column(ForeignKey("findings.id"),primary_key=True)
    status: Mapped[str]=mapped_column(String(24),default="new")
    confidence: Mapped[int | None]=mapped_column(nullable=True)
    reason: Mapped[str]=mapped_column(Text,default="")
    version: Mapped[int]=mapped_column(default=1)
    updated_by: Mapped[int | None]=mapped_column(ForeignKey("users.id"),nullable=True)
    updated_at: Mapped[datetime]=mapped_column(DateTime,default=datetime.utcnow)


class AlertReviewEvent(Base):
    __tablename__="alert_review_events"
    id: Mapped[int]=mapped_column(primary_key=True)
    finding_id: Mapped[int]=mapped_column(ForeignKey("findings.id"),index=True)
    actor_id: Mapped[int]=mapped_column(ForeignKey("users.id"))
    from_status: Mapped[str]=mapped_column(String(24))
    to_status: Mapped[str]=mapped_column(String(24))
    confidence: Mapped[int | None]=mapped_column(nullable=True)
    reason: Mapped[str]=mapped_column(Text)
    created_at: Mapped[datetime]=mapped_column(DateTime,default=datetime.utcnow)


class WazuhAlert(Base):
    __tablename__="wazuh_alerts"
    __table_args__=(UniqueConstraint("instance","external_id",name="uq_wazuh_identity"),)
    id: Mapped[int]=mapped_column(primary_key=True)
    instance: Mapped[str]=mapped_column(String(128),index=True)
    external_id: Mapped[str]=mapped_column(String(128))
    agent_id: Mapped[str]=mapped_column(String(64))
    rule_id: Mapped[str]=mapped_column(String(64))
    rule_level: Mapped[int]
    content_sha256: Mapped[str]=mapped_column(String(64))
    raw_json: Mapped[str]=mapped_column(Text)
    finding_id: Mapped[int]=mapped_column(ForeignKey("findings.id"),unique=True)
    event_id: Mapped[int]=mapped_column(ForeignKey("normalized_log_events.id"),unique=True)
    correlated_incident_id: Mapped[int | None]=mapped_column(ForeignKey("incidents.id"),nullable=True)
    imported_by: Mapped[int]=mapped_column(ForeignKey("users.id"))
    imported_at: Mapped[datetime]=mapped_column(DateTime,default=datetime.utcnow)


class WazuhCorrelation(Base):
    __tablename__="wazuh_correlations"
    fingerprint: Mapped[str]=mapped_column(String(64),primary_key=True)
    incident_id: Mapped[int]=mapped_column(ForeignKey("incidents.id"))
    created_at: Mapped[datetime]=mapped_column(DateTime,default=datetime.utcnow)
