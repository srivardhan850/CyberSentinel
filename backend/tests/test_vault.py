import hashlib,json,stat
from datetime import datetime
import pytest
from sqlalchemy import select,func
from app.forensics import vault
from app.models import EvidenceArtifact,EvidenceCustody,EvidenceVerification
from test_auth import lab,sign_in


@pytest.fixture
def evidence_lab(lab,monkeypatch,tmp_path):
    monkeypatch.setenv("EVIDENCE_VAULT_DIR",str(tmp_path))
    yield lab
    for file in tmp_path.rglob("*.bin"):file.chmod(stat.S_IRUSR|stat.S_IWUSR)


def upload(c,h,case_id=None,content=b"CYBERSENTINEL_STATIC_TEST_ONLY"):
    if case_id is None:
        case=c.post("/api/incidents",headers=h,json={"title":"Forensic investigation","severity":"high","description":"Preserve authorized lab artifact"}).json()
    else:case=c.get(f"/api/incidents/{case_id}",headers=h).json()
    response=c.post(f'/api/incidents/{case["id"]}/evidence/upload',headers=h,files={"file":("original.txt",content)},data={
        "source":"Authorized lab acquisition","collected_at":"2026-01-01T10:00:00Z","expected_case_version":str(case["version"])})
    assert response.status_code==201,response.text
    return response.json()


def test_preservation_working_copy_and_manifest(evidence_lab):
    c,_=evidence_lab;h=sign_in(c,"soc_analyst");row=upload(c,h)
    original=vault.storage_path(row["id"]);data=original.read_bytes();mtime=original.stat().st_mtime_ns
    assert row["sha256"]==hashlib.sha256(data).hexdigest() and row["collector_name"]=="soc_analyst"
    assert row["source"] and row["collected_at"] and row["storage_reference"].startswith("evidence://")
    assert row["chain_validation"]["valid"] and row["integrity_verifications"][0]["status"]=="verified"
    result=c.post(f'/api/evidence-vault/{row["id"]}/analyze',headers=h,json={"expected_version":row["version"]})
    assert result.status_code==200,result.text
    row=result.json();copy=row["working_copies"][0]
    assert vault.storage_path(row["id"],copy["id"]).read_bytes()==data
    assert copy["analysis"]["inspection"]["yara"]["status"]=="completed"
    assert original.read_bytes()==data and original.stat().st_mtime_ns==mtime
    downloaded=c.get(f'/api/evidence-vault/{row["id"]}/original',headers=h)
    assert downloaded.status_code==200 and downloaded.content==data and "attachment" in downloaded.headers["content-disposition"]
    manifest=c.get(f'/api/evidence-vault/{row["id"]}/manifest',headers=h)
    assert manifest.status_code==200
    envelope=manifest.json()
    assert vault.digest(envelope["manifest"])==envelope["manifest_sha256"]
    assert envelope["manifest"]["evidence"]["chain_validation"]["valid"]
    assert envelope["manifest"]["evidence"]["custody"][-1]["action"]=="manifest_exported"
    assert envelope["manifest"]["evidence"]["sha256"]==row["sha256"]


def test_tamper_detection_refuses_download_and_analysis(evidence_lab):
    c,_=evidence_lab;h=sign_in(c,"soc_analyst");row=upload(c,h)
    path=vault.storage_path(row["id"]);path.chmod(0o600);path.write_bytes(b"modified original")
    checked=c.post(f'/api/evidence-vault/{row["id"]}/verify',headers=h,json={"expected_version":row["version"]}).json()
    assert checked["integrity_verifications"][0]["status"]=="mismatch"
    assert checked["sha256"]==row["sha256"] and checked["chain_validation"]["valid"]
    assert c.get(f'/api/evidence-vault/{row["id"]}/original',headers=h).status_code==409
    current=c.get(f'/api/evidence-vault/{row["id"]}',headers=h).json()
    assert c.post(f'/api/evidence-vault/{row["id"]}/analyze',headers=h,json={"expected_version":current["version"]}).status_code==409
    assert not c.get(f'/api/evidence-vault/{row["id"]}',headers=h).json()["working_copies"]


def test_custody_notes_transfers_and_stale_versions(evidence_lab):
    c,_=evidence_lab;h=sign_in(c,"soc_analyst");admin=sign_in(c,"administrator");row=upload(c,h)
    noted=c.post(f'/api/evidence-vault/{row["id"]}/notes',headers=h,json={"expected_version":row["version"],"content":"Original received through approved lab procedure"})
    assert noted.status_code==201 and noted.json()["notes"][0]["actor_id"]==row["collector_id"]
    assert c.post(f'/api/evidence-vault/{row["id"]}/notes',headers=h,json={"expected_version":row["version"],"content":"Stale note"}).status_code==409
    row=noted.json();recipient=c.get("/api/auth/me",headers=admin).json()["id"]
    transferred=c.post(f'/api/evidence-vault/{row["id"]}/transfer',headers=h,json={"expected_version":row["version"],"recipient_id":recipient,"reason":"Hand over to lead investigator"})
    assert transferred.status_code==200 and transferred.json()["custodian_id"]==recipient
    assert transferred.json()["chain_validation"]["valid"]
    assert c.post(f'/api/evidence-vault/{row["id"]}/transfer',headers=h,json={"expected_version":transferred.json()["version"],"recipient_id":row["collector_id"],"reason":"Cannot transfer after handover"}).status_code==403


def test_modified_custody_history_exports_diagnostic_manifest(evidence_lab):
    c,factory=evidence_lab;h=sign_in(c,"soc_analyst");row=upload(c,h)
    with factory() as db:
        entry=db.scalar(select(EvidenceCustody).where(EvidenceCustody.evidence_id==row["id"]).order_by(EvidenceCustody.sequence))
        entry.detail_json='{"tampered":true}';db.commit()
    assert not c.get(f'/api/evidence-vault/{row["id"]}',headers=h).json()["chain_validation"]["valid"]
    assert c.get(f'/api/evidence-vault/{row["id"]}/original',headers=h).status_code==409
    manifest=c.get(f'/api/evidence-vault/{row["id"]}/manifest',headers=h).json()["manifest"]
    assert not manifest["evidence"]["chain_validation"]["valid"] and not manifest["export_recorded_in_custody"]
    with factory() as db:
        entry=db.scalar(select(EvidenceCustody).where(EvidenceCustody.evidence_id==row["id"]).order_by(EvidenceCustody.sequence))
        entry.detail_json='not valid json';db.commit()
    diagnostic=c.get(f'/api/evidence-vault/{row["id"]}/manifest',headers=h)
    assert diagnostic.status_code==200 and diagnostic.json()["manifest"]["evidence"]["custody"][0]["error"]


def test_vault_permissions_and_input_validation(evidence_lab):
    c,factory=evidence_lab;h=sign_in(c,"soc_analyst");row=upload(c,h);viewer=sign_in(c,"viewer")
    for suffix in ("","/original","/manifest"):
        assert c.get(f'/api/evidence-vault/{row["id"]}{suffix}',headers=viewer).status_code==403
    for suffix in ("verify","analyze","transfer","notes"):
        assert c.post(f'/api/evidence-vault/{row["id"]}/{suffix}',headers=viewer,json={}).status_code==403
    case=c.get(f'/api/incidents/{row["incident_id"]}',headers=h).json()
    r=c.post(f'/api/incidents/{case["id"]}/evidence/upload',headers=h,files={"file":("other.txt",b"data")},data={
        "source":"Valid source","collected_at":"2026-01-01T10:00:00Z","expected_case_version":case["version"],"expected_sha256":"a"*64})
    assert r.status_code==422
    with factory() as db:assert db.scalar(select(func.count(EvidenceArtifact.id)))==1


def test_real_soar_verification_and_dry_run_do_not_change_original(evidence_lab,monkeypatch):
    c,_=evidence_lab;h=sign_in(c,"soc_analyst");admin=sign_in(c,"administrator");row=upload(c,h)
    p=c.post("/api/soar/playbooks",headers=admin,json={"name":"evidence_verification","version":1,"steps":[{"action":"verify_evidence","retry_delay_seconds":0}]}).json()
    calls=[];original=vault.read_bytes
    def spy(*args,**kwargs):calls.append(1);return original(*args,**kwargs)
    monkeypatch.setattr(vault,"read_bytes",spy)
    def run(dry,key):
        response=c.post("/api/soar/runs",headers=h,json={"incident_id":row["incident_id"],"playbook_id":p["id"],"evidence_id":row["id"],"reason":"Verify original integrity safely","idempotency_key":key,"dry_run":dry})
        assert response.status_code==201,response.text
        item=response.json()
        if not dry:
            decision=c.post(f'/api/soar/runs/{item["id"]}/decision',headers=admin,json={"expected_revision":item["revision"],"reason":"Reviewed exact evidence check"})
            assert decision.status_code==200,decision.text
            item=decision.json()
        executed=c.post(f'/api/soar/runs/{item["id"]}/execute',headers=h,json={"expected_revision":item["revision"]})
        assert executed.status_code==200,executed.text
        return executed.json()
    dry=run(True,"evidence_dry_run")
    assert dry["status"]=="succeeded" and not calls
    verified=run(False,"evidence_real_check")
    assert verified["steps"][0]["status"]=="succeeded" and len(calls)==1
    path=vault.storage_path(row["id"]);path.chmod(0o600);path.write_bytes(b"changed evidence")
    failed=run(False,"evidence_tampered_check")
    assert failed["status"]=="failed" and not failed["retryable"]
    assert "mismatch" in failed["steps"][0]["attempt_log"][0]["detail"]


def test_truncated_custody_tail_is_detected(evidence_lab):
    c,factory=evidence_lab;h=sign_in(c,"soc_analyst");row=upload(c,h)
    with factory() as db:
        last=db.scalar(select(EvidenceCustody).where(EvidenceCustody.evidence_id==row["id"]).order_by(EvidenceCustody.sequence.desc()))
        db.delete(last);db.commit()
    result=c.get(f'/api/evidence-vault/{row["id"]}',headers=h).json()
    assert not result["chain_validation"]["valid"]
