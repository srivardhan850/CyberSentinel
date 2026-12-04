from fastapi import APIRouter,Depends,File,Form,HTTPException,UploadFile,Query
from sqlalchemy import select
from sqlalchemy.orm import Session
from ..security.auth import require
from ..database import get_db
from ..models import WazuhAlert
from ..schemas.soc import WazuhCorrelationRequest
from ..services.serialization import serialize
from ..services.uploads import read_limited
from ..services.realtime import manager
from ..collectors.wazuh import parse_export,import_alerts,correlate_alerts
from ..config import ROOT_DIR
from fastapi import Response

router=APIRouter(prefix="/api/siem/wazuh",tags=["offline Wazuh integration"])


@router.post("/import")
async def import_export(instance: str=Form("wazuh-lab"),file: UploadFile=File(...),user=Depends(require("operate")),db: Session=Depends(get_db)):
    import re
    if not re.fullmatch(r"[A-Za-z0-9_.-]{1,128}",instance):raise HTTPException(422,"Instance label must use 1–128 letters, numbers, dots, underscores or hyphens.")
    data=await read_limited(file,4_000_000,"Wazuh export exceeds the 4 MB lab limit.")
    result=import_alerts(db,parse_export(data),instance,user)
    if result["accepted"]:await manager.broadcast({"type":"wazuh_imported","count":result["accepted"]})
    return result


@router.get("/alerts",dependencies=[Depends(require("read"))])
def alerts(instance: str | None=Query(None,max_length=128),limit: int=Query(100,ge=1,le=200),offset: int=Query(0,ge=0),db: Session=Depends(get_db)):
    query=select(WazuhAlert)
    if instance:query=query.where(WazuhAlert.instance==instance)
    return [{k:v for k,v in serialize(row).items() if k!="raw_json"} for row in db.scalars(query.order_by(WazuhAlert.id.desc()).offset(offset).limit(limit)).all()]


@router.get("/sample",dependencies=[Depends(require("read"))])
def sample():
    return Response((ROOT_DIR/"sample_logs"/"wazuh_alerts.json").read_bytes(),media_type="application/json",headers={"Content-Disposition":'attachment; filename="wazuh-synthetic-sample.json"'})


@router.post("/correlate")
async def correlate(body: WazuhCorrelationRequest,user=Depends(require("operate")),db: Session=Depends(get_db)):
    result=correlate_alerts(db,body,user)
    if body.create_incidents:await manager.broadcast({"type":"wazuh_correlated","groups":len(result["groups"])})
    return result
