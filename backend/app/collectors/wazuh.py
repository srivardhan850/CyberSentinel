"""Offline Wazuh exports: validate, normalize, deduplicate and correlate locally."""
import hashlib
import ipaddress
import json
from collections import defaultdict
from datetime import datetime,timezone,timedelta
from fastapi import HTTPException
from sqlalchemy import select,update
from sqlalchemy.exc import IntegrityError
from ..models import NormalizedLogEvent,WazuhAlert,WazuhCorrelation,Finding,FindingOrigin,Incident,IncidentFinding,AdditionalTechnique
from ..forensics.vault import canonical
from ..services import cases
from ..services.alerts import category
from ..forensics.evidence_manager import link_reference
from ..forensics.timeline import record_event
from ..soar.playbook_engine import trigger_playbook
from ..security.auth import audit


def field(data,path,default=None):
    for part in path.split("."):
        if not isinstance(data,dict):return default
        data=data.get(part)
    return data if data is not None else default


def text(value,maximum,required=False):
    if value is None and not required:return None
    if not isinstance(value,str) or len(value)>maximum or required and not value.strip() or any(ord(c)<32 and c not in "\n\t\r" for c in value):
        raise ValueError("Invalid Wazuh string field")
    return value


def normalize(item):
    wrapper=item
    if not isinstance(item,dict):raise ValueError("Expected an alert object")
    item=item.get("_source",item)
    if not isinstance(item,dict):raise ValueError("Expected an alert source object")
    raw=json.dumps(item,sort_keys=True,separators=(",",":"),allow_nan=False)
    if len(raw.encode())>64_000:raise ValueError("Alert exceeds 64 KB")
    ts=field(item,"timestamp",item.get("@timestamp"))
    parsed=datetime.fromisoformat(text(ts,80,True).replace("Z","+00:00"))
    if parsed.tzinfo is None:raise ValueError("Timestamp requires UTC offset")
    level=field(item,"rule.level")
    if type(level)is not int or not 0<=level<=15:raise ValueError("Rule level must be 0..15")
    rule_id=text(str(field(item,"rule.id","")),64,True)
    description=text(field(item,"rule.description"),1000,True)
    agent=text(field(item,"agent.id"),64,True)
    host=text(field(item,"agent.name",f"agent-{agent}"),255,True)
    external=text(str(item.get("id",wrapper.get("_id","sha256:"+hashlib.sha256(raw.encode()).hexdigest()))),128,True)
    source=field(item,"data.srcip",field(item,"data.src_ip",field(item,"data.win.eventdata.ipAddress")))
    if source in (None,"-",""):source=None
    else:source=str(ipaddress.ip_address(source))
    event_id=field(item,"data.win.system.eventID")
    if event_id is not None:
        event_id=int(event_id)
        if not 0<=event_id<=65535:raise ValueError("Invalid Windows event ID")
    user=text(field(item,"data.srcuser",field(item,"data.dstuser",field(item,"data.win.eventdata.targetUserName"))),255)
    techniques=field(item,"rule.mitre.id",[])
    names=field(item,"rule.mitre.technique",[])
    import re
    if not isinstance(techniques,list) or len(techniques)>30 or any(not isinstance(t,str) or not re.fullmatch(r"T\d{4}(?:\.\d{3})?",t) for t in techniques):
        raise ValueError("Invalid MITRE technique identifiers")
    if not isinstance(names,list) or any(not isinstance(n,str) or len(n)>180 for n in names):raise ValueError("Invalid technique names")
    return {"raw":raw,"sha256":hashlib.sha256(raw.encode()).hexdigest(),"external_id":external,"rule_id":rule_id,"level":level,
        "description":description,"agent_id":agent,"host":host,"source_ip":source,"user":user,"event_id":event_id,
        "timestamp":parsed.astimezone(timezone.utc).replace(tzinfo=None),"severity":"critical" if level>=13 else "high" if level>=10 else "medium" if level>=5 else "low",
        "mitre_id":techniques[0] if techniques else None,"mitre_name":names[0] if names and techniques else None,"techniques":techniques,"technique_names":names}


def parse_export(data):
    try:
        content=data.decode("utf-8-sig")
        try:document=json.loads(content)
        except json.JSONDecodeError:document=[json.loads(line) for line in content.splitlines() if line.strip()]
        if isinstance(document,dict) and isinstance(document.get("hits"),dict):document=document["hits"].get("hits",[])
        items=document if isinstance(document,list) else [document]
        if not 1<=len(items)<=500:raise ValueError("Provide 1..500 alerts")
        return [normalize(item) for item in items]
    except (ValueError,TypeError,KeyError,RecursionError,OverflowError):
        raise HTTPException(422,"Invalid Wazuh export. Supply 1–500 JSON/NDJSON alerts (or hits.hits/_source documents), each at most 64 KB, with timestamp/offset, rule and agent fields.")


def import_alerts(db,records,instance,user):
    unique={};pending=[];duplicates=0;existing_ids=[]
    for record in records:
        key=record["external_id"]
        if key in unique:
            if unique[key]!=record["sha256"]:raise HTTPException(409,"Export contains conflicting content for one Wazuh alert identity.")
            duplicates+=1;continue
        unique[key]=record["sha256"]
        existing=db.scalar(select(WazuhAlert).where(WazuhAlert.instance==instance,WazuhAlert.external_id==key))
        if existing:
            if existing.content_sha256!=record["sha256"]:raise HTTPException(409,"Wazuh alert identity already exists with different content. Verify the instance label and export.")
            duplicates+=1;existing_ids.append(existing.id)
        else:pending.append(record)
    rows=[]
    try:
        for r in pending:
            normalized={"source":"wazuh","instance":instance,"external_id":r["external_id"],"agent_id":r["agent_id"],"host":r["host"],
                "timestamp":r["timestamp"].isoformat()+"Z","source_ip":r["source_ip"],"user":r["user"],"action":r["description"],
                "rule_id":r["rule_id"],"rule_level":r["level"],"mitre_ids":r["techniques"],"event_id":r["event_id"]}
            event=NormalizedLogEvent(source="wazuh",origin="wazuh_export",host=r["host"],event_id=r["event_id"],event_time=r["timestamp"],
                source_ip=r["source_ip"],action=r["description"][:128],username=r["user"],raw_text=r["raw"],normalized_json=canonical(normalized),ingested_by=user.id)
            finding=Finding(title=r["description"][:180],severity=r["severity"],source_ip=r["source_ip"],mitre_id=r["mitre_id"],mitre_name=r["mitre_name"],
                evidence=f"Wazuh {instance}, agent {r['agent_id']} ({r['host']}), rule {r['rule_id']}, level {r['level']}, event {r['external_id']}. Imported rule context; analyst validation required.")
            db.add_all([event,finding]);db.flush()
            seen=set([r["mitre_id"]])
            for index,technique in enumerate(r["techniques"]):
                if technique in seen:continue
                seen.add(technique);db.add(AdditionalTechnique(finding_id=finding.id,technique_id=technique,name=r["technique_names"][index] if len(r["technique_names"])>index else None))
            db.add(FindingOrigin(finding_id=finding.id,source="wazuh",category=category(r["description"])))
            row=WazuhAlert(instance=instance,external_id=r["external_id"],agent_id=r["agent_id"],rule_id=r["rule_id"],rule_level=r["level"],
                content_sha256=r["sha256"],raw_json=r["raw"],finding_id=finding.id,event_id=event.id,imported_by=user.id)
            db.add(row);rows.append(row)
        db.flush();ids=[r.id for r in rows]
        audit(db,user.id,"wazuh_export_imported",f"instance={instance}; accepted={len(rows)}; duplicates={duplicates}")
    except IntegrityError:
        db.rollback();raise HTTPException(409,"Concurrent Wazuh import. Retry the same export.")
    return {"received":len(records),"accepted":len(rows),"duplicates":duplicates,"alert_ids":ids,"existing_alert_ids":existing_ids,
            "note":"Offline import only. Wazuh severity is source rule priority, not confidence or a confirmed compromise. No case or response was executed."}


def correlate_alerts(db,body,user):
    ids=set(body.alert_ids)
    rows=db.scalars(select(WazuhAlert).where(WazuhAlert.id.in_(ids))).all()
    if len(rows)!=len(ids):raise HTTPException(404,"One or more Wazuh alerts were not found.")
    grouped=defaultdict(list)
    for row in rows:
        event=db.get(NormalizedLogEvent,row.event_id)
        key=(row.instance,row.agent_id,"source:"+event.source_ip if event.source_ip else "rule:"+row.rule_id)
        grouped[key].append((row,event))
    results=[]
    try:
        for key,members in grouped.items():
            windows=[]
            for member in sorted(members,key=lambda x:x[1].event_time):
                if not windows or member[1].event_time-windows[-1][0][1].event_time>timedelta(minutes=10):windows.append([])
                windows[-1].append(member)
            for window in windows:
                if len(window)<2:continue
                selected=[r for r,_ in window];fingerprint=hashlib.sha256(canonical(sorted(r.id for r in selected)).encode()).hexdigest()
                prior=db.get(WazuhCorrelation,fingerprint)
                case_ids={r.correlated_incident_id for r in selected if r.correlated_incident_id}
                item={"alert_ids":[r.id for r in selected],"instance":key[0],"agent_id":key[1],"basis":key[2],"window_start":window[0][1].event_time,"window_end":window[-1][1].event_time,
                    "incident_id":prior.incident_id if prior else None,"created":False}
                mutated_case=False
                if body.create_incidents and not prior:
                    if len(case_ids)>1:
                        item["review_required"]="Alerts already span multiple cases; no automatic merge performed."
                    else:
                        incident=cases.get_incident(db,next(iter(case_ids))) if case_ids else None
                        fresh=[r for r in selected if not r.correlated_incident_id]
                        if incident and cases.stage(incident) in {"closed","false_positive"}:
                            item["incident_id"]=incident.id;item["review_required"]="Prior case is closed/disposed; fresh alerts require a separate analyst-reviewed grouping."
                        elif incident:
                            cases.claim_version(db,incident)
                            for row in fresh:
                                linked=db.scalar(select(IncidentFinding.id).where(IncidentFinding.incident_id==incident.id,IncidentFinding.finding_id==row.finding_id))
                                if not linked:
                                    finding=db.get(Finding,row.finding_id)
                                    link_reference(db,incident,user,"finding",finding.title,reference_id=finding.id)
                                changed=db.execute(update(WazuhAlert).where(WazuhAlert.id==row.id,WazuhAlert.correlated_incident_id.is_(None)).values(correlated_incident_id=incident.id))
                                if changed.rowcount!=1:raise IntegrityError("Concurrent correlation",{},None)
                            item["incident_id"]=incident.id
                            mutated_case=True
                            db.add(WazuhCorrelation(fingerprint=fingerprint,incident_id=incident.id))
                        else:
                            findings=[db.get(Finding,r.finding_id) for r in selected]
                            severity=max((f.severity for f in findings),key=lambda s:["low","medium","high","critical"].index(s))
                            incident=Incident(title=f"Wazuh related alerts: {window[0][1].host}"[:180],severity=severity,status="new",
                                description=f"Potential related Wazuh alert group from {key[0]}, agent {key[1]}, {key[2]}, within ten minutes. Imported source context requires analyst validation.",
                                response_action="Review evidence; containment requires administrator-approved simulation.")
                            cases.initialize(db,incident,user,[f.id for f in findings])
                            db.add(WazuhCorrelation(fingerprint=fingerprint,incident_id=incident.id));db.flush()
                            for row in selected:
                                changed=db.execute(update(WazuhAlert).where(WazuhAlert.id==row.id,WazuhAlert.correlated_incident_id.is_(None)).values(correlated_incident_id=incident.id))
                                if changed.rowcount!=1:raise IntegrityError("Concurrent correlation",{},None)
                            trigger_playbook(incident,[],db,user,commit=False,notify=False)
                            item["incident_id"],item["created"]=incident.id,True
                            mutated_case=True
                    if item["incident_id"] and mutated_case:
                        record_event(db,item["incident_id"],user.id,"wazuh_correlated","Imported Wazuh alert grouping reviewed.",{"alert_ids":item["alert_ids"]})
                results.append(item)
        if body.create_incidents:audit(db,user.id,"wazuh_cases_correlated",f"groups={len(results)}")
    except IntegrityError:
        db.rollback();raise HTTPException(409,"Concurrent Wazuh correlation. Refresh and retry the same selection.")
    return {"groups":results,"note":"Candidate relationships only. Cases remain New; no automatic confirmation or real response."}
