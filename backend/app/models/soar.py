from datetime import datetime
from sqlalchemy import ForeignKey,String,Text,DateTime,UniqueConstraint
from sqlalchemy.orm import Mapped,mapped_column
from ..database import Base


class PlaybookVersion(Base):
    __tablename__="playbook_versions"
    __table_args__=(UniqueConstraint("name","version",name="uq_playbook_version"),)
    id: Mapped[int]=mapped_column(primary_key=True)
    name: Mapped[str]=mapped_column(String(64))
    version: Mapped[int]
    definition_json: Mapped[str]=mapped_column(Text)
    sha256: Mapped[str]=mapped_column(String(64))
    published_by: Mapped[int | None]=mapped_column(ForeignKey("users.id"),nullable=True)
    published_at: Mapped[datetime]=mapped_column(DateTime,default=datetime.utcnow)


class PlaybookRun(Base):
    __tablename__="playbook_runs"
    __table_args__=(UniqueConstraint("requested_by","idempotency_key",name="uq_run_request_key"),)
    id: Mapped[str]=mapped_column(String(32),primary_key=True)
    incident_id: Mapped[int]=mapped_column(ForeignKey("incidents.id"),index=True)
    playbook_id: Mapped[int]=mapped_column(ForeignKey("playbook_versions.id"))
    snapshot_json: Mapped[str]=mapped_column(Text)
    snapshot_sha256: Mapped[str]=mapped_column(String(64))
    request_sha256: Mapped[str]=mapped_column(String(64))
    idempotency_key: Mapped[str]=mapped_column(String(64))
    inputs_json: Mapped[str]=mapped_column(Text)
    dry_run: Mapped[bool]
    requested_by: Mapped[int]=mapped_column(ForeignKey("users.id"))
    reason: Mapped[str]=mapped_column(Text)
    status: Mapped[str]=mapped_column(String(32))
    revision: Mapped[int]=mapped_column(default=1)
    lease_token: Mapped[str | None]=mapped_column(String(32),nullable=True)
    lease_until: Mapped[datetime | None]=mapped_column(DateTime,nullable=True)
    created_at: Mapped[datetime]=mapped_column(DateTime,default=datetime.utcnow)
    updated_at: Mapped[datetime]=mapped_column(DateTime,default=datetime.utcnow)


class PlaybookApproval(Base):
    __tablename__="playbook_approvals"
    id: Mapped[int]=mapped_column(primary_key=True)
    run_id: Mapped[str]=mapped_column(ForeignKey("playbook_runs.id"),index=True)
    actor_id: Mapped[int]=mapped_column(ForeignKey("users.id"))
    decision: Mapped[str]=mapped_column(String(16))
    reason: Mapped[str]=mapped_column(Text)
    snapshot_sha256: Mapped[str]=mapped_column(String(64))
    created_at: Mapped[datetime]=mapped_column(DateTime,default=datetime.utcnow)


class PlaybookStep(Base):
    __tablename__="playbook_steps"
    __table_args__=(UniqueConstraint("run_id","position",name="uq_run_step"),)
    id: Mapped[int]=mapped_column(primary_key=True)
    run_id: Mapped[str]=mapped_column(ForeignKey("playbook_runs.id"),index=True)
    position: Mapped[int]
    action: Mapped[str]=mapped_column(String(40))
    target: Mapped[str]=mapped_column(String(255))
    status: Mapped[str]=mapped_column(String(32),default="pending")
    attempts: Mapped[int]=mapped_column(default=0)
    max_attempts: Mapped[int]
    retry_delay_seconds: Mapped[int]
    retryable: Mapped[bool]=mapped_column(default=True)
    next_retry_at: Mapped[datetime | None]=mapped_column(DateTime,nullable=True)


class StepAttempt(Base):
    __tablename__="step_attempts"
    __table_args__=(UniqueConstraint("step_id","number",name="uq_step_attempt"),)
    id: Mapped[int]=mapped_column(primary_key=True)
    step_id: Mapped[int]=mapped_column(ForeignKey("playbook_steps.id"),index=True)
    number: Mapped[int]
    status: Mapped[str]=mapped_column(String(32))
    detail: Mapped[str]=mapped_column(Text,default="")
    started_at: Mapped[datetime]=mapped_column(DateTime,default=datetime.utcnow)
    finished_at: Mapped[datetime | None]=mapped_column(DateTime,nullable=True)


class RunEvent(Base):
    __tablename__="run_events"
    id: Mapped[int]=mapped_column(primary_key=True)
    run_id: Mapped[str]=mapped_column(ForeignKey("playbook_runs.id"),index=True)
    actor_id: Mapped[int]=mapped_column(ForeignKey("users.id"))
    action: Mapped[str]=mapped_column(String(50))
    detail: Mapped[str]=mapped_column(Text)
    created_at: Mapped[datetime]=mapped_column(DateTime,default=datetime.utcnow)
