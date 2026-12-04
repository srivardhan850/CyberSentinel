from datetime import datetime
from sqlalchemy import Boolean, DateTime, ForeignKey, Integer, String, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column
from ..database import Base

class CollectedEvent(Base):
    __tablename__ = "collected_events"
    __table_args__ = (UniqueConstraint("host", "stream_id", "record_id", name="uq_windows_record"),)
    id: Mapped[int] = mapped_column(primary_key=True)
    host: Mapped[str] = mapped_column(String(255), index=True)
    stream_id: Mapped[str] = mapped_column(String(64))
    record_id: Mapped[int] = mapped_column(Integer)
    event_id: Mapped[int] = mapped_column(Integer, index=True)
    event_time: Mapped[datetime] = mapped_column(DateTime, index=True)
    received_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)
    collector_id: Mapped[int] = mapped_column(ForeignKey("users.id"))
    raw_json: Mapped[str] = mapped_column(Text)



class CollectionDetection(Base):
    __tablename__ = "collection_detections"
    fingerprint: Mapped[str] = mapped_column(String(64), primary_key=True)
    finding_id: Mapped[int] = mapped_column(ForeignKey("findings.id"))
    emitted_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)



class Finding(Base):
    __tablename__ = "findings"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    title: Mapped[str] = mapped_column(String(180))
    severity: Mapped[str] = mapped_column(String(20))
    source_ip: Mapped[str | None] = mapped_column(String(64), nullable=True)
    mitre_id: Mapped[str | None] = mapped_column(String(32), nullable=True)
    mitre_name: Mapped[str | None] = mapped_column(String(180), nullable=True)
    evidence: Mapped[str] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)



class DetectionRule(Base):
    __tablename__ = "detection_rules"
    id: Mapped[int] = mapped_column(primary_key=True)
    title: Mapped[str] = mapped_column(String(180), unique=True)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
