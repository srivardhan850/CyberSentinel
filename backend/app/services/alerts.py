import json
from datetime import datetime
from fastapi import HTTPException
from sqlalchemy import select,update
from sqlalchemy.exc import IntegrityError
from ..models import Finding,FindingOrigin,AlertReview,AlertReviewEvent,WazuhAlert,AdditionalTechnique
from ..services.serialization import serialize
from ..services.explanations import explain_finding
from ..security.auth import audit

STATES={"new":["triage","false_positive"],"triage":["investigating","resolved","false_positive"],
        "investigating":["resolved","false_positive"],"resolved":["triage"],"false_positive":["triage"]}


def category(title):
    value=title.lower()
    if any(v in value for v in ("brute","login","logon","authentication","identity","credential")):return "authentication"
    if any(v in value for v in ("sql","script injection","cross-site","traversal","web shell","metadata service","command injection")):return "web_attacks"
    if any(v in value for v in ("port scan","dns","exfiltration","ids/ips","network")):return "network"
    if any(v in value for v in ("malware","file integrity","file triage")):return "file_triage"
    if any(v in value for v in ("powershell","execution","persistence","ransomware","audit log","endpoint","process")):return "endpoint"
    return "other"


def result(db,finding,include_raw=False):
    review=db.get(AlertReview,finding.id);origin=db.get(FindingOrigin,finding.id)
    imported=db.scalar(select(WazuhAlert).where(WazuhAlert.finding_id==finding.id))
    explanation=explain_finding(serialize(finding))
    if imported:explanation["confidence"]="Imported Wazuh rule context; analyst validation required."
    imported_data={key:value for key,value in serialize(imported).items() if key!="raw_json"} if imported else None
    if imported_data is not None and include_raw:imported_data["raw"]=json.loads(imported.raw_json)
    techniques=([{"id":finding.mitre_id,"name":finding.mitre_name}] if finding.mitre_id else [])+[
        {"id":r.technique_id,"name":r.name} for r in db.scalars(select(AdditionalTechnique).where(AdditionalTechnique.finding_id==finding.id)).all()]
    return {**serialize(finding),"explanation":explanation,"source":origin.source if origin else "local_rules",
        "category":origin.category if origin else category(finding.title),"status":review.status if review else "new",
        "confidence":review.confidence if review else None,"confidence_basis":"analyst supplied; not a calibrated probability",
        "review_reason":review.reason if review else "","version":review.version if review else 1,
        "allowed_transitions":STATES[review.status if review else "new"],
        "wazuh":imported_data,"techniques":techniques}


def review_alert(db,finding_id,user,body):
    finding=db.get(Finding,finding_id)
    if not finding:raise HTTPException(404,"Alert not found.")
    review=db.get(AlertReview,finding_id)
    current=review.status if review else "new"
    if body.status!=current and body.status not in STATES[current]:raise HTTPException(409,"Alert triage transition is not allowed.")
    if not review:
        review=AlertReview(finding_id=finding_id);db.add(review)
        try:db.flush()
        except IntegrityError:db.rollback();raise HTTPException(409,"Alert changed. Refresh before reviewing.")
    changed=db.execute(update(AlertReview).where(AlertReview.finding_id==finding_id,AlertReview.version==body.expected_version)
        .values(status=body.status,confidence=body.confidence,reason=body.reason,updated_by=user.id,updated_at=datetime.utcnow(),version=AlertReview.version+1))
    if changed.rowcount!=1:db.rollback();raise HTTPException(409,"Alert changed. Refresh before reviewing.")
    db.add(AlertReviewEvent(finding_id=finding_id,actor_id=user.id,from_status=current,to_status=body.status,confidence=body.confidence,reason=body.reason))
    audit(db,user.id,"alert_triaged",f"alert={finding_id}; {current}->{body.status}")
    return result(db,finding)
