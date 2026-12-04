import sys
from pathlib import Path
from types import SimpleNamespace

import pytest
import yara
from sqlalchemy import func,select

from app.file_analysis import inspect_file,entropy
from app.intelligence import summarize_static_file
from app.models import FileAnalysis,StaticInspection
from app import static_inspection
from app.malware import yara_scanner
from test_auth import lab,sign_in


@pytest.mark.parametrize("data,kind",[(b"%PDF-1.7 hello","pdf"),(b"PK\x03\x04fake","zip"),(b"\x7fELFfake","elf"),
                                     (b"\x89PNG\r\n\x1a\n","png"),(b"hello classroom","text"),(b"","empty")])
def test_content_signatures_ignore_filename_extension(data,kind):
    result=inspect_file("renamed.dat",data)
    assert result["inspection"]["file_type"]["kind"]==kind


def test_entropy_is_indicator_and_scoring_is_explainable():
    data=bytes(range(256))*16
    result=inspect_file("compressed.bin",data)
    assert entropy(data)==8.0
    assert result["threat_score"]==sum(s["points"] for s in result["inspection"]["score_contributions"])
    assert result["risk_level"]=="medium"
    summary=summarize_static_file(result)
    assert "do not establish malware or safety" in summary["summary"]
    assert "compression" in " ".join(summary["evidence"])


def test_ascii_utf16_and_yara_matching():
    text="powershell.exe -EncodedCommand REDACTED"
    result=inspect_file("sample.txt",text.encode()+b"\x00\x00"+"lsass.exe".encode("utf-16le"))
    details=result["inspection"]
    assert {m["category"] for m in details["strings"]["matches"]}=={"encoded_script","credential_terms"}
    assert any(m["encoding"]=="utf-16le" for m in details["strings"]["matches"])
    assert "EncodedScriptReview" in {m["rule"] for m in details["yara"]["matches"]}
    assert details["yara"]["rules_sha256"]
    harmless=inspect_file("marker.txt",b"CYBERSENTINEL_STATIC_TEST_ONLY")
    assert harmless["threat_score"]==0 and harmless["inspection"]["yara"]["matches"]


def test_malformed_pe_and_real_benign_pe():
    assert inspect_file("truncated.exe",b"MZ\x00\x00")["inspection"]["pe"]["status"]=="malformed"
    data=Path(sys.executable).read_bytes()
    if not data.startswith(b"MZ"):
        pytest.skip("Windows Python PE fixture unavailable on this platform")
    result=inspect_file("disguised.txt",data)
    pe=result["inspection"]["pe"]
    assert result["inspection"]["file_type"]["kind"]=="pe"
    assert pe["status"]=="parsed" and pe["imports"] and pe["sections"]
    assert all(s["entropy"] is None or 0<=s["entropy"]<=8 for s in pe["sections"])
    assert pe["authenticode"]=="not_verified"


def test_yara_timeout_is_not_a_clean_result(monkeypatch):
    def timeout(**kwargs): raise yara.TimeoutError("test timeout")
    monkeypatch.setattr(yara_scanner,"compile_rules",lambda source:SimpleNamespace(match=timeout))
    result=inspect_file("sample.txt",b"harmless text")
    assert result["inspection"]["yara"]["status"]=="timeout"


def test_overlapping_pe_sections_have_a_total_entropy_budget(monkeypatch):
    sections=[SimpleNamespace(Name=b".test",PointerToRawData=0,SizeOfRawData=8_000_000,Misc_VirtualSize=8_000_000,Characteristics=0) for _ in range(8)]
    fake=SimpleNamespace(FILE_HEADER=SimpleNamespace(NumberOfSections=8,Machine=0x14c,Characteristics=0,TimeDateStamp=0),
        OPTIONAL_HEADER=SimpleNamespace(AddressOfEntryPoint=0,ImageBase=0x400000,Subsystem=3),sections=sections,
        parse_data_directories=lambda **kwargs:None,get_warnings=lambda:[],close=lambda:None)
    monkeypatch.setattr(static_inspection.pefile,"PE",lambda **kwargs:fake)
    result=static_inspection.inspect_pe(b"MZ"+b"a"*8_000_000)
    assert sum(s["entropy_sample_bytes"] for s in result["sections"])<=4_000_000
    assert result["sections"][-1]["entropy"] is None


def test_file_api_persists_details_and_upgrades_legacy_rows(lab,monkeypatch):
    c,factory=lab
    from app import threat_intelligence
    def no_external(): raise AssertionError("File upload must never contact a reputation provider")
    monkeypatch.setattr(threat_intelligence,"provider_client",no_external)
    analyst=sign_in(c,"soc_analyst")
    data=b"CYBERSENTINEL_STATIC_TEST_ONLY"
    result=inspect_file("original.txt",data);result.pop("inspection")
    with factory() as db:
        db.add(FileAnalysis(**result));db.commit()
    assert c.get("/api/files",headers=analyst).json()[0]["inspection"] is None
    response=c.post("/api/files/analyze",headers=analyst,files={"file":("renamed.txt",data)})
    assert response.status_code==200
    result=response.json()
    assert result["already_analyzed"] and result["inspection"]["yara"]["status"]=="completed"
    assert result["filename"]=="original.txt" and result["submitted_filename"]=="renamed.txt"
    with factory() as db:
        assert db.scalar(select(func.count(FileAnalysis.id)))==1
        assert db.scalar(select(func.count(StaticInspection.file_id)))==1
    viewer=sign_in(c,"viewer")
    assert c.get("/api/files",headers=viewer).json()[0]["inspection"]
    assert c.post("/api/files/analyze",headers=viewer,files={"file":("data.txt",data)}).status_code==403
