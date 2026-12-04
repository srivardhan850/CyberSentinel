import json
from datetime import datetime,timedelta,timezone

import httpx
import pytest
from sqlalchemy import select,func

from app import threat_intelligence as ti
from app.models import IntelligenceRecord,LocalIOC,IncidentResponse,Finding,FileAnalysis
from test_auth import lab,sign_in


@pytest.fixture
def intel_lab(lab,monkeypatch):
    monkeypatch.setenv("TI_ENABLED_PROVIDERS","")
    for key,_ in ti.PROVIDERS.values(): monkeypatch.delenv(key,raising=False)
    return lab


@pytest.fixture
def mocked_providers(monkeypatch):
    requests=[]
    monkeypatch.setenv("TI_ENABLED_PROVIDERS",",".join(ti.PROVIDERS))
    for key,_ in ti.PROVIDERS.values(): monkeypatch.setenv(key,"secret-test-key")
    def handler(request):
        requests.append(request)
        if request.url.host=="www.virustotal.com":
            assert request.method=="GET"
            return httpx.Response(200,json={"data":{"attributes":{"last_analysis_stats":{"malicious":3,"harmless":60},"last_analysis_date":1700000000}}})
        if request.url.host=="api.abuseipdb.com":
            return httpx.Response(200,json={"data":{"abuseConfidenceScore":91,"totalReports":14,"lastReportedAt":"2026-01-01T00:00:00Z"}})
        if request.url.host=="otx.alienvault.com":
            return httpx.Response(200,json={"pulse_info":{"count":4}})
        if request.url.host=="urlhaus-api.abuse.ch":
            return httpx.Response(200,json={"query_status":"ok","url_count":2,"url_status":"online"})
        raise AssertionError("Unexpected network destination")
    monkeypatch.setattr(ti,"provider_client",lambda:httpx.Client(transport=httpx.MockTransport(handler),follow_redirects=False))
    return requests


@pytest.mark.parametrize("value,kind,expected",[("EXAMPLE.COM.","domain","example.com"),("A"*64,"hash","a"*64),
    ("2001:4860:4860::8888","ip","2001:4860:4860::8888"),("HTTPS://EXAMPLE.COM:443/a?x=1","url","https://example.com/a?x=1")])
def test_indicator_canonicalization(value,kind,expected):
    assert ti.normalize_indicator(value,kind)==(expected,kind)


@pytest.mark.parametrize("value",["file:///etc/passwd","https://user:secret@example.com/a","https://example.com/#secret","bad host", "example.com\nheader"])
def test_invalid_indicators_rejected(value):
    with pytest.raises(ValueError): ti.normalize_indicator(value)


def test_disabled_providers_and_read_lookup_never_use_network(intel_lab,monkeypatch):
    c,_=intel_lab
    def deny(): raise AssertionError("No network expected")
    monkeypatch.setattr(ti,"provider_client",deny)
    analyst=sign_in(c,"soc_analyst")
    r=c.post("/api/threat-intelligence/enrich",headers=analyst,json={"value":"8.8.8.8","providers":["virustotal"]})
    assert r.status_code==200 and r.json()["results"][0]["status"]=="disabled"
    viewer=sign_in(c,"viewer")
    r=c.get("/api/threat-intelligence/lookup?value=evil.example",headers=viewer)
    assert r.status_code==200 and r.json()["reputation"]=="unknown" and r.json()["risk_score"] is None
    assert c.post("/api/threat-intelligence/enrich",headers=viewer,json={"value":"8.8.8.8"}).status_code==403


def test_provenance_caching_expiry_and_incident_link(intel_lab,mocked_providers):
    c,factory=intel_lab
    h=sign_in(c,"soc_analyst")
    case=c.post("/api/incidents",headers=h,json={"title":"IOC review","severity":"medium","description":"Validate provider context"}).json()
    body={"value":"8.8.8.8","providers":["virustotal","abuseipdb","otx","urlhaus"],"incident_id":case["id"]}
    response=c.post("/api/threat-intelligence/enrich",headers=h,json=body)
    assert response.status_code==200
    results=response.json()["results"]
    assert len(mocked_providers)==4
    assert all(r["source"] and r["retrieved_at"] and r["expires_at"] and r["incident_id"]==case["id"] for r in results)
    assert all(r["confidence"] is None for r in results)
    assert "secret-test-key" not in response.text
    again=c.post("/api/threat-intelligence/enrich",headers=h,json=body).json()
    assert len(mocked_providers)==4 and all(r["cached"] for r in again["results"])
    assert again["results"][0]["retrieved_at"]==results[0]["retrieved_at"]
    other=c.post("/api/incidents",headers=h,json={"title":"Second case","severity":"medium","description":"Same cached context"}).json()
    body_other={**body,"incident_id":other["id"]}
    linked=c.post("/api/threat-intelligence/enrich",headers=h,json=body_other).json()
    assert len(mocked_providers)==4 and all(r["incident_id"]==other["id"] for r in linked["results"])
    assert linked["results"][0]["retrieved_at"]==results[0]["retrieved_at"]
    with factory() as db:
        rows=db.scalars(select(IntelligenceRecord)).all()
        for row in rows: row.expires_at=datetime.utcnow()-timedelta(seconds=1)
        db.commit()
        assert db.scalar(select(func.count(Finding.id)))==0
        assert db.scalar(select(func.count(IncidentResponse.id)))==len(case["playbook"])+len(other["playbook"])
    c.post("/api/threat-intelligence/enrich",headers=h,json=body)
    assert len(mocked_providers)==8
    history=c.get(f'/api/threat-intelligence/history?incident_id={case["id"]}',headers=h).json()
    assert len(history)==8 and any(r["expired"] for r in history)


def test_local_ioc_controls_expiry_and_no_safety_verdict(intel_lab):
    c,factory=intel_lab
    admin,analyst=sign_in(c,"administrator"),sign_in(c,"soc_analyst")
    body={"value":"EXAMPLE.COM.","source":"approved classroom feed","description":"Synthetic IOC for testing","confidence":65,
          "expires_at":(datetime.now(timezone.utc)+timedelta(days=1)).isoformat()}
    assert c.post("/api/threat-intelligence/iocs",headers=analyst,json=body).status_code==403
    r=c.post("/api/threat-intelligence/iocs",headers=admin,json=body)
    assert r.status_code==201
    ioc=r.json()
    lookup=c.get("/api/threat-intelligence/lookup?value=example.com",headers=analyst).json()
    assert lookup["results"][0]["status"]=="matched" and lookup["reputation"]=="unknown"
    match=lookup["results"][0]["context"]["matches"][0]
    assert match["source"]==body["source"] and match["confidence"]==65
    enriched=c.post("/api/threat-intelligence/enrich",headers=analyst,json={"value":"example.com"}).json()
    assert enriched["results"][0]["source"]=="local" and enriched["results"][0]["retrieved_at"]
    with factory() as db:
        row=db.get(LocalIOC,ioc["id"]);row.expires_at=datetime.utcnow()-timedelta(seconds=1);db.commit()
    assert c.get("/api/threat-intelligence/lookup?value=example.com",headers=analyst).json()["results"][0]["status"]=="not_found"
    assert c.post(f'/api/threat-intelligence/iocs/{ioc["id"]}/disable',headers=admin,json={}).json()["active"] is False


def test_file_reputation_sends_only_stored_hash(intel_lab,mocked_providers):
    c,_=intel_lab
    h=sign_in(c,"soc_analyst")
    private=b"confidential classroom document, never upload to a provider"
    result=c.post("/api/files/analyze",headers=h,files={"file":("private.txt",private)}).json()
    assert not mocked_providers
    response=c.post(f'/api/files/{result["id"]}/reputation',headers=h,json={"providers":["virustotal"]})
    assert response.status_code==200 and len(mocked_providers)==1
    request=mocked_providers[0]
    assert request.url.path.endswith(result["sha256"]) and request.method=="GET"
    assert not request.content and private.decode() not in str(request.url)


@pytest.mark.parametrize("status,payload,expected",[(429,{},"rate_limited"),(401,{},"error"),(500,{},"error"),(200,{"nonsense":True},"error"),(404,{},"not_found"),(302,{},"error")])
def test_provider_failures_are_bounded_and_sanitized(intel_lab,monkeypatch,status,payload,expected):
    c,_=intel_lab
    monkeypatch.setenv("TI_ENABLED_PROVIDERS","virustotal");monkeypatch.setenv("VIRUSTOTAL_API_KEY","secret-key")
    def handler(request):return httpx.Response(status,json=payload,headers={"Location":"https://untrusted.example"})
    monkeypatch.setattr(ti,"provider_client",lambda:httpx.Client(transport=httpx.MockTransport(handler),follow_redirects=False))
    h=sign_in(c,"soc_analyst")
    response=c.post("/api/threat-intelligence/enrich",headers=h,json={"value":"a"*64,"providers":["virustotal"]})
    assert response.status_code==200 and response.json()["results"][0]["status"]==expected
    assert "secret-key" not in response.text


def test_private_ips_are_kept_local_and_urls_are_not_visited(intel_lab,mocked_providers):
    c,_=intel_lab
    h=sign_in(c,"soc_analyst")
    r=c.post("/api/threat-intelligence/enrich",headers=h,json={"value":"127.0.0.1","providers":["virustotal","abuseipdb","otx","urlhaus"]})
    assert all(r["status"]=="not_applicable" for r in r.json()["results"]) and not mocked_providers
    url="https://example.com/sample"
    r=c.post("/api/threat-intelligence/enrich",headers=h,json={"value":url,"providers":["virustotal","otx","urlhaus"]})
    assert r.status_code==200 and len(mocked_providers)==3
    assert all(request.url.host in {"www.virustotal.com","otx.alienvault.com","urlhaus-api.abuse.ch"} for request in mocked_providers)
    assert mocked_providers[-1].method=="POST" and b"url=" in mocked_providers[-1].content


@pytest.mark.parametrize("failure",["timeout","oversized","bad_json"])
def test_network_and_payload_failures_do_not_escape_secrets(intel_lab,monkeypatch,failure):
    c,_=intel_lab
    monkeypatch.setenv("TI_ENABLED_PROVIDERS","virustotal");monkeypatch.setenv("VIRUSTOTAL_API_KEY","secret-key")
    def handler(request):
        if failure=="timeout": raise httpx.ReadTimeout("secret-key must never be echoed",request=request)
        return httpx.Response(200,content=b"x"*(1_000_001 if failure=="oversized" else 20))
    monkeypatch.setattr(ti,"provider_client",lambda:httpx.Client(transport=httpx.MockTransport(handler)))
    h=sign_in(c,"soc_analyst")
    result=c.post("/api/threat-intelligence/enrich",headers=h,json={"value":"a"*64,"providers":["virustotal"]})
    assert result.status_code==200 and result.json()["results"][0]["status"]=="error"
    assert "secret-key" not in result.text
