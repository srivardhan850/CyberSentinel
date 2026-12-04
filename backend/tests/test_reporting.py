from io import BytesIO
import json
from pathlib import Path
from pypdf import PdfReader
from app.models import Finding,AdditionalTechnique,IntelligenceRecord
from test_auth import lab,sign_in
from test_cases import create,details,advance


def pdf_text(response):
    assert response.status_code==200,response.text
    return "\n".join(page.extract_text() for page in PdfReader(BytesIO(response.content)).pages)


def test_professional_report_narrative_roles_versions_and_pdf(lab):
    c,_=lab;analyst=sign_in(c,"soc_analyst");viewer=sign_in(c,"viewer")
    case=create(c,analyst);id=case["id"]
    body={"expected_version":case["version"],"executive_summary":"Review <b>literal markup</b> & evidence.","business_impact":"Business impact remains unquantified.",
          "root_cause_status":"hypothesis","root_cause":"Possible exposed credentials; correlate evidence reference 1 before confirmation.",
          "recommendations":"Rotate credentials after validation.","limitations":"Source authentication logs are incomplete."}
    assert c.post(f"/api/incidents/{id}/report-narrative",headers=viewer,json=body).status_code==403
    assert c.post(f"/api/incidents/{id}/report-narrative",headers=analyst,json={**body,"root_cause":" "}).status_code==422
    saved=c.post(f"/api/incidents/{id}/report-narrative",headers=analyst,json=body)
    assert saved.status_code==200,saved.text
    assert saved.json()["version"]==case["version"]+1
    assert c.post(f"/api/incidents/{id}/report-narrative",headers=analyst,json=body).status_code==409
    text=pdf_text(c.get(f"/api/incidents/{id}/report.pdf",headers=analyst))
    for section in ["Executive summary","Incident information","Detection evidence","Attack timeline","MITRE ATT&CK","IOC analysis","Forensic evidence","Root cause","Response actions","Recommendations","Limitations"]:assert section in text
    assert "<b>literal markup</b>" in text and "hypothesis" in text and body["recommendations"] in text
    restricted=c.get(f"/api/incidents/{id}/report.json",headers=viewer).json()
    assert "report_narrative" not in restricted and "related_alerts" not in restricted
    viewer_text=pdf_text(c.get(f"/api/incidents/{id}/report.pdf",headers=viewer))
    assert body["root_cause"] not in viewer_text and "Restricted detail" in viewer_text
    events=c.get(f"/api/incidents/{id}/timeline",headers=analyst).json()
    revision=next(r for r in events if r["type"]=="report_narrative_updated")
    assert revision["data"]["narrative"]["root_cause_status"]=="hypothesis"
    assert advance(c,analyst,id,"triage").status_code==200
    assert advance(c,analyst,id,"false_positive").status_code==200
    closed=advance(c,analyst,id,"closed",closure_summary="Review complete",lessons_learned="Improve collection").json()
    assert c.post(f"/api/incidents/{id}/report-narrative",headers=analyst,json={**body,"expected_version":closed["version"]}).status_code==409


def test_report_source_lineage_techniques_and_case_isolation(lab):
    c,factory=lab;h=sign_in(c,"soc_analyst")
    sample=Path(__file__).resolve().parents[2]/"sample_logs/wazuh_alerts.json"
    imported=c.post("/api/siem/wazuh/import",headers=h,data={"instance":"report-lab"},files={"file":("alerts.json",sample.read_bytes(),"application/json")}).json()
    alerts=c.get("/api/siem/wazuh/alerts",headers=h).json()
    chosen=next(r for r in alerts if r["id"]==imported["alert_ids"][0])
    case=create(c,h,finding_ids=[chosen["finding_id"]]);id=case["id"]
    with factory() as db:
        db.add(AdditionalTechnique(finding_id=chosen["finding_id"],technique_id="T9999",name="Synthetic test mapping"))
        db.add(Finding(title="UNRELATED SECRET ALERT",severity="high",evidence="UNRELATED EVIDENCE"));db.commit()
    report=c.get(f"/api/incidents/{id}/report.json",headers=h)
    assert report.status_code==200,report.text
    data=report.json()
    assert len(data["matched_events"])==1 and data["matched_events"][0]["finding_id"]==chosen["finding_id"]
    assert any(t["id"]=="T9999" for t in data["related_alerts"][0]["techniques"])
    times=[r["time"] for r in data["attack_timeline"]]
    assert times==sorted(times)
    text=pdf_text(c.get(f"/api/incidents/{id}/report.pdf",headers=h))
    assert "T9999" in text and chosen["rule_id"] in text and "UNRELATED SECRET" not in text
    assert "unknown" in text and "Not established" in text


def test_pdf_long_untrusted_text_and_pagination(lab):
    c,_=lab;h=sign_in(c,"soc_analyst");case=create(c,h)
    content="Evidence <img src='http://invalid.local'> & literal text. "*150
    body={"expected_version":case["version"],"executive_summary":content,"root_cause_status":"unknown"}
    saved=c.post(f"/api/incidents/{case['id']}/report-narrative",headers=h,json=body)
    assert saved.status_code==200
    response=c.get(f"/api/incidents/{case['id']}/report.pdf",headers=h)
    reader=PdfReader(BytesIO(response.content))
    assert len(reader.pages)>1
    assert all("Page " in p.extract_text() for p in reader.pages)


def test_ingestion_latency_scope_and_no_alert_null(lab):
    c,_=lab;h=sign_in(c,"soc_analyst")
    safe=c.post("/api/logs/analyze",headers=h,json={"content":"ordinary application startup"}).json()
    assert safe["findings_created"]==0 and safe["processing"]["ingestion_to_persisted_alert_ms"] is None
    content="\n".join(f"Jan 01 10:00:0{i} lab sshd: Failed password for user from 192.0.2.1 port 22 ssh2" for i in range(8))
    flagged=c.post("/api/logs/analyze",headers=h,json={"content":content}).json()
    assert flagged["findings_created"]>0 and flagged["processing"]["ingestion_to_persisted_alert_ms"]>=0


def test_report_includes_vault_integrity_intelligence_and_automation(lab,monkeypatch,tmp_path):
    from datetime import datetime,timedelta
    from test_vault import upload
    from test_soar import publish,request,execute
    c,factory=lab;h=sign_in(c,"soc_analyst");admin=sign_in(c,"administrator")
    monkeypatch.setenv("EVIDENCE_VAULT_DIR",str(tmp_path))
    artifact=upload(c,h);id=artifact["incident_id"]
    definition=publish(c,admin)
    incident=c.get(f"/api/incidents/{id}",headers=h).json()
    run,_=request(c,h,incident,definition)
    assert execute(c,h,run).status_code==200
    pending,_=request(c,h,incident,definition,False,"report_approval_001")
    decision=c.post(f"/api/soar/runs/{pending['id']}/decision",headers=admin,json={"expected_revision":pending["revision"],"decision":"approve","reason":"Reviewed synthetic report fixture"})
    assert decision.status_code==200
    assert execute(c,h,decision.json()).status_code==200
    actor=c.get("/api/auth/me",headers=h).json()["id"]
    with factory() as db:
        db.add(IntelligenceRecord(indicator="synthetic.example",kind="domain",source="local",status="matched",confidence=60,
            expires_at=datetime.utcnow()-timedelta(days=1),incident_id=id,requested_by=actor,context_json='{"basis":"synthetic fixture"}'))
        db.commit()
    snapshot=c.get(f"/api/incidents/{id}/report.json",headers=h).json()
    assert snapshot["vault_artifacts"][0]["verification_history"][0]["status"]=="verified"
    assert snapshot["vault_artifacts"][0]["chain_validation"]["valid"]
    assert {run["id"],pending["id"]}<={r["id"] for r in snapshot["automation_runs"]}
    text=pdf_text(c.get(f"/api/incidents/{id}/report.pdf",headers=h))
    text=" ".join(text.split())
    for expected in [artifact["id"],artifact["sha256"],"synthetic.example","Expired: True","Versioned approval","simulated","dry_run"]:assert expected in text
    assert len(c.get(f"/api/incidents/{id}/report.json",headers=h).json()["vault_artifacts"][0]["verification_history"])==1
    for file in tmp_path.rglob("*.bin"):file.chmod(0o600)


def test_detection_metric_denominators():
    from app.train_models import metrics
    result=metrics([0,0,0,1,1],[0,0,1,1,0],1)
    assert result["confusion_matrix"]=={"tn":2,"fp":1,"fn":1,"tp":1}
    assert result["precision"]==result["recall"]==result["f1"]==0.5
    assert result["false_positive_rate"]==1/3
    assert metrics([1],[1],1)["false_positive_rate"] is None
