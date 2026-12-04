from datetime import datetime,timedelta
from sqlalchemy import select,func,union_all,literal,case
from ..models import (Finding,Incident,FileAnalysis,CollectedEvent,NormalizedLogEvent,AlertReview,FindingOrigin,WazuhAlert)
from .cases import summary
from .alerts import category


def overview(db):
    now=datetime.utcnow()
    severity=dict(db.execute(select(Finding.severity,func.count(Finding.id)).group_by(Finding.severity)).all())
    open_alerts=db.scalar(select(func.count(Finding.id)).outerjoin(AlertReview).where(func.coalesce(AlertReview.status,"new").not_in(["resolved","false_positive"]))) or 0
    incident_states=dict(db.execute(select(Incident.status,func.count(Incident.id)).group_by(Incident.status)).all())
    if "open" in incident_states:incident_states["new"]=incident_states.get("new",0)+incident_states.pop("open")
    category_counts={key:0 for key in ("authentication","web_attacks","network","endpoint","file_triage","other")}
    for title,explicit,count in db.execute(select(Finding.title,FindingOrigin.category,func.count(Finding.id)).outerjoin(FindingOrigin).group_by(Finding.title,FindingOrigin.category)).all():
        key=explicit or category(title);category_counts[key]=category_counts.get(key,0)+count
    ips=db.execute(select(Finding.source_ip,func.count(Finding.id)).where(Finding.source_ip.is_not(None)).group_by(Finding.source_ip).order_by(func.count(Finding.id).desc()).limit(5)).all()
    arrivals=union_all(select(CollectedEvent.received_at.label("received_at")),select(NormalizedLogEvent.received_at)).subquery()
    since=now.replace(hour=0,minute=0,second=0,microsecond=0)-timedelta(days=6)
    by_day={str(day):count for day,count in db.execute(select(func.date(arrivals.c.received_at),func.count()).where(arrivals.c.received_at>=since).group_by(func.date(arrivals.c.received_at))).all()}
    days=[(now-timedelta(days=i)).date().isoformat() for i in reversed(range(7))]
    recent=union_all(
        select(Finding.created_at.label("time"),literal("alert").label("type"),Finding.id.label("id"),Finding.title.label("title"),Finding.severity.label("severity")),
        select(Incident.created_at,literal("incident"),Incident.id,Incident.title,Incident.severity),
        select(FileAnalysis.created_at,literal("file"),FileAnalysis.id,FileAnalysis.filename,FileAnalysis.risk_level)).subquery()
    recent_rows=db.execute(select(recent).order_by(recent.c.time.desc()).limit(8)).mappings().all()
    priorities=case({"critical":0,"high":1,"medium":2,"low":3},value=Incident.severity,else_=4)
    queue=db.scalars(select(Incident).where(Incident.status!="closed").order_by(priorities,Incident.created_at.desc()).limit(6)).all()
    return {"generated_at":now,"event_count":db.scalar(select(func.count()).select_from(arrivals)) or 0,
        "finding_count":sum(severity.values()),"open_alerts":open_alerts,
        "critical_incidents":db.scalar(select(func.count(Incident.id)).where(Incident.severity=="critical",Incident.status!="closed")) or 0,
        "resolved_cases":incident_states.get("closed",0),"open_incidents":sum(v for k,v in incident_states.items() if k!="closed"),
        "analyzed_files":db.scalar(select(func.count(FileAnalysis.id))) or 0,"wazuh_alert_count":db.scalar(select(func.count(WazuhAlert.id))) or 0,
        "severity_breakdown":severity,"detection_categories":category_counts,"incident_states":incident_states,
        "top_source_ips":[{"ip":ip,"count":count} for ip,count in ips],"ingestion_history":[{"day":day,"count":by_day.get(day,0)} for day in days],
        "recent_activity":[dict(r) for r in recent_rows],"incident_queue":[summary(db,r) for r in queue],
        "platform":{"mode":"local defensive learning lab","dynamic_analysis":"disabled","ai":"experimental trained baselines and local explanations"},
        "data_note":"Counts reflect stored lab records, including any operator-imported synthetic samples; they are not production measurements."}
