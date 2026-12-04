"""Evidence-scoped report snapshots and escaped, paginated PDF rendering."""
import html,json
from datetime import datetime,timezone
from io import BytesIO
from sqlalchemy import select
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import Paragraph,SimpleDocTemplate,Spacer
from . import cases
from .serialization import serialize
from .alerts import result as alert_detail
from ..models import (Finding,IncidentFinding,WazuhAlert,NormalizedLogEvent,ResponseApproval,
    IncidentResponse,PlaybookRun,PlaybookApproval,PlaybookStep,StepAttempt,EvidenceVerification)


def report_snapshot(db,incident,include_details):
    case=cases.detail(db,incident) if include_details else cases.summary(db,incident)
    case.update(report_schema_version=1,generated_at=datetime.now(timezone.utc),report_scope="analyst" if include_details else "viewer summary")
    if not include_details:return case
    ids=select(IncidentFinding.finding_id).where(IncidentFinding.incident_id==incident.id)
    case["related_alerts"]=[alert_detail(db,r) for r in db.scalars(select(Finding).where(Finding.id.in_(ids)).order_by(Finding.id))]
    case["matched_events"]=[]
    for source in db.scalars(select(WazuhAlert).where(WazuhAlert.finding_id.in_(ids)).order_by(WazuhAlert.id)):
        event=db.get(NormalizedLogEvent,source.event_id)
        if event:case["matched_events"].append({**serialize(event),"finding_id":source.finding_id,"source_rule_id":source.rule_id,"source_alert_id":source.external_id,"instance":source.instance})
    for key,model in (("response_approvals",ResponseApproval),("response_actions",IncidentResponse)):
        case[key]=[serialize(r) for r in db.scalars(select(model).where(model.incident_id==incident.id).order_by(model.id))]
    case["automation_runs"]=[]
    for run in db.scalars(select(PlaybookRun).where(PlaybookRun.incident_id==incident.id).order_by(PlaybookRun.created_at,PlaybookRun.id)):
        steps=[]
        for step in db.scalars(select(PlaybookStep).where(PlaybookStep.run_id==run.id).order_by(PlaybookStep.position)):
            attempts=[serialize(r) for r in db.scalars(select(StepAttempt).where(StepAttempt.step_id==step.id).order_by(StepAttempt.number))]
            steps.append({**serialize(step),"attempt_records":attempts})
        case["automation_runs"].append({"id":run.id,"playbook_id":run.playbook_id,"status":run.status,"dry_run":run.dry_run,
            "snapshot_sha256":run.snapshot_sha256,"created_at":run.created_at,"steps":steps,
            "approvals":[serialize(r) for r in db.scalars(select(PlaybookApproval).where(PlaybookApproval.run_id==run.id).order_by(PlaybookApproval.id))]})
    for artifact in case["vault_artifacts"]:
        artifact["verification_history"]=[serialize(r) for r in db.scalars(select(EvidenceVerification).where(EvidenceVerification.evidence_id==artifact["id"]).order_by(EvidenceVerification.id))]
    chronology=[{"time":r["created_at"],"kind":"case activity","detail":r["type"]+": "+r["detail"]} for r in case["timeline"]]
    chronology += [{"time":r["created_at"],"kind":"alert generated","detail":f"Alert #{r['id']}: {r['title']}"} for r in case["related_alerts"]]
    for event in case["matched_events"]:
        chronology.append({"time":event["event_time"] or event["received_at"],"kind":"source event" if event["event_time"] else "event received (source time absent)","detail":f"log:{event['id']} / source {event['source_alert_id']} / rule {event['source_rule_id']}"})
    for ref in case["evidence_references"]:
        if ref["kind"]=="event":chronology.append({"time":ref["snapshot"].get("event_time") or ref["added_at"],"kind":"linked Windows event","detail":f"Event {ref['reference']}: {ref['label']}"})
    def time_key(row):
        value=row["time"]
        if isinstance(value,str):value=datetime.fromisoformat(value.replace("Z","+00:00"))
        return (value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value).timestamp()
    case["attack_timeline"]=sorted(chronology,key=time_key)
    return case


def render_case_report(case,include_details):
    output=BytesIO();styles=getSampleStyleSheet()
    doc=SimpleDocTemplate(output,pagesize=letter,title=f"CyberSentinel {case['case_id']}",author="CyberSentinel AI")
    story=[Paragraph("CyberSentinel AI - Incident Case Report",styles["Title"]),Spacer(1,12)]
    def paragraph(value,style="BodyText"):
        story.extend([Paragraph(html.escape(str(value)).replace("\n","<br/>"),styles[style]),Spacer(1,7)])
    def section(title,value):paragraph(title,"Heading2");paragraph(value)
    def dump(value):return json.dumps(value,default=str,ensure_ascii=True,sort_keys=True)
    narrative=case.get("report_narrative") or {}
    section("Executive summary",narrative.get("executive_summary") or case.get("closure_summary") or case["title"]+"\n"+case["description"])
    paragraph("Business impact (analyst assessment): "+(narrative.get("business_impact") or "Not assessed; no quantified business impact is established."))
    analyst=case.get("assigned_analyst")
    section("Incident information",f"{case['case_id']} | Severity: {case['severity']} | Status: {case['status']} | Version: {case['version']}\nAssigned analyst: {analyst['username'] if analyst else 'Unassigned'}\nFinal disposition: {case.get('final_disposition') or 'Not recorded'}\nCreated (UTC): {case['created_at']}\nUpdated (UTC): {case.get('updated_at')}\nGenerated (UTC): {case.get('generated_at',datetime.now(timezone.utc))}\nScope: {case.get('report_scope','analyst')}")
    if include_details:
        section("Detection evidence","Only explicitly linked alerts and event references are included. Rule matches are investigation indicators.")
        for alert in case.get("related_alerts",[]):
            paragraph(f"Alert #{alert['id']}: {alert['title']} | {alert['severity']} | Source: {alert.get('source','unrecorded')}\nConfidence: {alert.get('confidence') if alert.get('confidence') is not None else 'unknown'} (analyst supplied)\n{alert['evidence']}")
        for event in case.get("matched_events",[]):paragraph(f"Matched event log:{event['id']} | Rule {event['source_rule_id']} | Source ID {event['source_alert_id']} | Instance {event['instance']}\nSource time: {event['event_time']} | Received: {event['received_at']} UTC\n{event['raw_text']}")
        for ref in case.get("evidence_references",[]):paragraph(f"Reference #{ref['id']}: {ref['label']} | Type {ref['kind']} | Record {ref['reference']}\nSHA-256: {ref.get('sha256') or 'not supplied'}\nSnapshot: {dump(ref['snapshot'])}\nReference snapshots do not establish original-file custody.")
        if not case.get("related_alerts") and not case.get("evidence_references"):paragraph("No detection evidence linked.")
        section("Attack timeline","Chronological source events, alert creation and case activity are distinct stages, not proven attacker actions.")
        for item in case.get("attack_timeline",[]):paragraph(f"{item['time']} UTC | {item['kind']} | {item['detail']}")
        section("MITRE ATT&CK","Supported mappings from linked detections; mappings do not prove successful exploitation.")
        mappings={}
        for alert in case.get("related_alerts",[]):
            for technique in alert.get("techniques",[]):mappings.setdefault((technique['id'],technique.get('name') or ''),[]).append(alert['id'])
        for (identifier,name),alerts in mappings.items():paragraph(f"{identifier} {name} | Supporting alerts: {alerts}")
        if not mappings:paragraph("No technique mappings recorded.")
        section("IOC analysis","Explicitly linked indicators and source context, not automatic malicious verdicts. Report export performs no external lookup.")
        for alert in case.get("related_alerts",[]):
            if alert.get("source_ip"):paragraph(f"IP {alert['source_ip']} | Observed in alert #{alert['id']}; analyst validation required.")
        for intel in case.get("intelligence",[]):paragraph(f"{intel.get('type','indicator')} {intel['indicator']} | Source {intel['source']} | Status {intel['status']} | Confidence {intel['confidence']}\nRetrieved {intel['retrieved_at']} UTC | Expires {intel['expires_at']} UTC | Expired: {intel.get('expired','unknown')}\nContext: {dump(intel.get('context',{}))}")
        for ref in case.get("evidence_references",[]):
            if ref["kind"]=="file":paragraph(f"Linked file SHA-256: {ref.get('sha256') or 'not supplied'} | Reference #{ref['id']}; no malicious verdict implied.")
        if not case.get("intelligence"):paragraph("No linked domain/hash/reputation intelligence records. IP observations alone do not establish compromise.")
        section("Forensic evidence","Preserved artifacts and recorded integrity history. Export does not rehash originals; use a fresh evidence manifest for current checks and full custody history.")
        for item in case.get("vault_artifacts",[]):
            paragraph(f"Evidence {item['id']}: {item['original_filename']}\nSource: {item['source']} | Collected {item['collected_at']} UTC by {item['collector_name']}\nSHA-256: {item['sha256']}\nStorage: {item['storage_reference']}\nCustody validation: {dump(item.get('chain_validation',{}))}")
            for check in item.get("verification_history",[]):paragraph("Recorded integrity verification: "+dump(check))
            if not item.get("verification_history"):paragraph("No integrity verification recorded.")
        if not case.get("vault_artifacts"):paragraph("No original evidence preserved in the vault for this case.")
        section("Root cause",f"Analyst root-cause status: {narrative.get('root_cause_status','unknown')}\n"+(narrative.get("root_cause") or "Not established. A detection or confirmed case disposition alone does not establish root cause."))
        section("Response actions","Approval, execution and dry-run outcomes are distinct. Host containment, termination and blocking remain simulated.")
        paragraph("Recommended response (not an execution record): "+case["response_action"])
        for approval in case.get("response_approvals",[]):paragraph("Case response approval: "+dump(approval))
        for action in case.get("response_actions",[]):paragraph("Recorded response: "+dump(action))
        for run in case.get("automation_runs",[]):
            paragraph(f"Run {run['id']} | Playbook {run['playbook_id']} | {run['status']} | Dry run: {run['dry_run']} | Definition SHA-256: {run['snapshot_sha256']}")
            for approval in run["approvals"]:paragraph("Versioned approval: "+dump(approval))
            for step in run["steps"]:
                paragraph(f"Step {step['position']}: {step['action']} | Target {step['target']} | Status {step['status']} | Attempts {step['attempts']}")
                for attempt in step["attempt_records"]:paragraph("Attempt: "+dump(attempt))
        paragraph("Recovery documentation: "+(case.get("recovery_summary") or "Not recorded."))
        section("Recommendations",narrative.get("recommendations") or case.get("lessons_learned") or "No case-specific recommendations recorded. Validate scope and root cause before selecting remediation.")
        section("Analyst notes","Recorded investigation notes; validate claims against cited evidence.")
        for note in case.get("notes",[]):paragraph(f"Note #{note['id']} | User {note['author_id']} | {note['created_at']} UTC\n{note['content']}")
    else:section("Restricted detail","Viewer summary omits analyst narratives, detection evidence, IOC context, forensic records and response histories. Request an authorized analyst report for those sections.")
    section("Limitations",(narrative.get("limitations") or "No case-specific limitations recorded.")+"\nValidate source integrity and hypotheses independently. Missing evidence is not evidence of absence. Source clocks may differ. Local custody chains are not externally anchored. No destructive host action is performed by this application.")
    if include_details:paragraph(f"Included notes: {len(case.get('notes',[]))} of {case.get('note_count',0)}; recorded case activities: {len([r for r in case.get('timeline',[]) if r.get('id') is not None])} of {case.get('timeline_count',0)}. Detail includes the latest 200 notes and first 500 activities; retrieve remaining pages through the API. Legacy rule matches may lack event-to-alert lineage; only explicitly linked source events are included.")
    def footer(canvas,document):
        canvas.saveState();canvas.setFont("Helvetica",9);canvas.drawString(42,25,f"{case['case_id']} | {case.get('report_scope','analyst')} | Page {document.page}");canvas.restoreState()
    doc.build(story,onFirstPage=footer,onLaterPages=footer)
    return output.getvalue()
