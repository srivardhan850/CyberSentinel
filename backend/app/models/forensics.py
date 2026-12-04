from datetime import datetime
from sqlalchemy import DateTime,ForeignKey,String,Text,UniqueConstraint
from sqlalchemy.orm import Mapped,mapped_column
from ..database import Base


class EvidenceArtifact(Base):
    __tablename__="evidence_artifacts"
    id: Mapped[str]=mapped_column(String(32),primary_key=True)
    incident_id: Mapped[int]=mapped_column(ForeignKey("incidents.id"),index=True)
    original_filename: Mapped[str]=mapped_column(String(255))
    source: Mapped[str]=mapped_column(String(1000))
    collected_at: Mapped[datetime]=mapped_column(DateTime)
    received_at: Mapped[datetime]=mapped_column(DateTime,default=datetime.utcnow)
    collector_id: Mapped[int]=mapped_column(ForeignKey("users.id"))
    collector_name: Mapped[str]=mapped_column(String(64))
    custodian_id: Mapped[int]=mapped_column(ForeignKey("users.id"))
    sha256: Mapped[str]=mapped_column(String(64))
    file_size: Mapped[int]
    version: Mapped[int]=mapped_column(default=1)
    custody_head: Mapped[str]=mapped_column(String(64),default="0"*64)
    custody_sequence: Mapped[int]=mapped_column(default=0)


class EvidenceCustody(Base):
    __tablename__="evidence_custody"
    __table_args__=(UniqueConstraint("evidence_id","sequence",name="uq_custody_sequence"),)
    id: Mapped[int]=mapped_column(primary_key=True)
    evidence_id: Mapped[str]=mapped_column(ForeignKey("evidence_artifacts.id"),index=True)
    sequence: Mapped[int]
    actor_id: Mapped[int]=mapped_column(ForeignKey("users.id"))
    action: Mapped[str]=mapped_column(String(64))
    detail_json: Mapped[str]=mapped_column(Text)
    created_at: Mapped[datetime]=mapped_column(DateTime,default=datetime.utcnow)
    previous_hash: Mapped[str]=mapped_column(String(64))
    entry_hash: Mapped[str]=mapped_column(String(64))


class EvidenceVerification(Base):
    __tablename__="evidence_verifications"
    id: Mapped[int]=mapped_column(primary_key=True)
    evidence_id: Mapped[str]=mapped_column(ForeignKey("evidence_artifacts.id"),index=True)
    actor_id: Mapped[int]=mapped_column(ForeignKey("users.id"))
    status: Mapped[str]=mapped_column(String(20))
    observed_sha256: Mapped[str | None]=mapped_column(String(64),nullable=True)
    checked_at: Mapped[datetime]=mapped_column(DateTime,default=datetime.utcnow)


class EvidenceNote(Base):
    __tablename__="evidence_notes"
    id: Mapped[int]=mapped_column(primary_key=True)
    evidence_id: Mapped[str]=mapped_column(ForeignKey("evidence_artifacts.id"),index=True)
    actor_id: Mapped[int]=mapped_column(ForeignKey("users.id"))
    content: Mapped[str]=mapped_column(Text)
    created_at: Mapped[datetime]=mapped_column(DateTime,default=datetime.utcnow)


class EvidenceWorkingCopy(Base):
    __tablename__="evidence_working_copies"
    id: Mapped[str]=mapped_column(String(32),primary_key=True)
    evidence_id: Mapped[str]=mapped_column(ForeignKey("evidence_artifacts.id"),index=True)
    sha256: Mapped[str]=mapped_column(String(64))
    created_by: Mapped[int]=mapped_column(ForeignKey("users.id"))
    created_at: Mapped[datetime]=mapped_column(DateTime,default=datetime.utcnow)
    analysis_json: Mapped[str | None]=mapped_column(Text,nullable=True)
