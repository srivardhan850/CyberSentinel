from fastapi import APIRouter,Depends,Query
from sqlalchemy import select
from sqlalchemy.orm import Session
from ..database import get_db
from ..models import PlaybookVersion,PlaybookRun,RunEvent
from ..security.auth import require,audit
from ..schemas.soar import PlaybookDefinition,RunRequest,RunMutation,ApprovalRequest,CancelRequest
from ..services.serialization import serialize
from ..soar import engine

router=APIRouter(prefix="/api/soar",tags=["versioned automation"])


@router.get("/playbooks",dependencies=[Depends(require("operate"))])
def playbooks(db: Session=Depends(get_db)):
    return [serialize(p) for p in db.scalars(select(PlaybookVersion).order_by(PlaybookVersion.name,PlaybookVersion.version)).all()]


@router.post("/playbooks",status_code=201)
def publish(body: PlaybookDefinition,user=Depends(require("admin")),db: Session=Depends(get_db)):
    row=engine.publish(db,body,user);audit(db,user.id,"playbook_version_published",f"{row.name}:{row.version}")
    return serialize(row)


@router.get("/runs",dependencies=[Depends(require("operate"))])
def runs(incident_id: int | None=None,limit: int=Query(100,ge=1,le=200),db: Session=Depends(get_db)):
    query=select(PlaybookRun)
    if incident_id is not None:query=query.where(PlaybookRun.incident_id==incident_id)
    return [serialize(r) for r in db.scalars(query.order_by(PlaybookRun.created_at.desc()).limit(limit)).all()]


@router.post("/runs",status_code=201)
def request_run(body: RunRequest,user=Depends(require("operate")),db: Session=Depends(get_db)):
    run=engine.create_run(db,body,user);audit(db,user.id,"playbook_run_requested",run.id)
    return engine.detail(db,run)


@router.get("/runs/{run_id}",dependencies=[Depends(require("operate"))])
def run_detail(run_id: str,db: Session=Depends(get_db)):
    return engine.detail(db,engine.get_run(db,run_id))


@router.get("/runs/{run_id}/logs",dependencies=[Depends(require("operate"))])
def logs(run_id: str,offset: int=Query(0,ge=0),limit: int=Query(200,ge=1,le=500),db: Session=Depends(get_db)):
    engine.get_run(db,run_id)
    return [serialize(r) for r in db.scalars(select(RunEvent).where(RunEvent.run_id==run_id).order_by(RunEvent.id).offset(offset).limit(limit)).all()]


@router.post("/runs/{run_id}/decision")
def decision(run_id: str,body: ApprovalRequest,user=Depends(require("admin")),db: Session=Depends(get_db)):
    run=engine.get_run(db,run_id);engine.decide(db,run,user,body)
    return engine.detail(db,run)


@router.post("/runs/{run_id}/execute")
def execute(run_id: str,body: RunMutation,user=Depends(require("operate")),db: Session=Depends(get_db)):
    run=engine.execute(db,engine.get_run(db,run_id),user,body.expected_revision)
    return engine.detail(db,run)


@router.post("/runs/{run_id}/recover")
def recover(run_id: str,body: RunMutation,user=Depends(require("admin")),db: Session=Depends(get_db)):
    run=engine.get_run(db,run_id);engine.recover(db,run,user,body.expected_revision)
    return engine.detail(db,run)


@router.post("/runs/{run_id}/cancel")
def cancel(run_id: str,body: CancelRequest,user=Depends(require("operate")),db: Session=Depends(get_db)):
    run=engine.get_run(db,run_id);engine.cancel(db,run,user,body)
    return engine.detail(db,run)
