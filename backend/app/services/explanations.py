from ..detection.mitre_mapper import finding_technique
from datetime import datetime
RECOMMENDATIONS = {
    "high": ["Temporarily block or rate-limit the source indicator.", "Preserve related logs and review affected accounts."],
    "critical": ["Isolate the affected endpoint using your approved procedure.", "Reset exposed credentials and begin incident containment."],
    "medium": ["Validate the request and monitor the source for repeat activity.", "Review the affected application input handling."],
    "low": ["Record the event and continue monitoring."],
}


def explain_finding(finding: dict) -> dict:
    severity = finding.get("severity", "medium")
    evidence = finding.get("evidence", "No raw evidence retained.")
    title = finding.get("title", "Security finding")
    source = finding.get("source_ip") or "an unknown source"
    return {
        "plain_english": f"{title} was detected from {source}.",
        "reason": evidence,
        "risk": severity.title(),
        "recommended_actions": RECOMMENDATIONS.get(severity, RECOMMENDATIONS["medium"]),
        "confidence": "heuristic evidence",
        "mitre": finding_technique(finding),
    }



def indicator_reputation(value: str, kind: str = "auto") -> dict:
    """Local, privacy-preserving enrichment—not an external reputation claim."""
    return {"indicator": value, "type": kind, "reputation": "unknown", "risk_score": None,
            "source": "local heuristic retired", "note": "Use the source-attributed local IOC and enrichment API. No reputation verdict is inferred from indicator text."}



def summarize_static_file(result: dict) -> dict:
    details = result.get("inspection")
    priority = result.get("risk_level", "low")
    signals = [s["explanation"] for s in details["score_contributions"]] if details else ["Legacy metadata-only result. Re-upload to run the current static checks."]
    if not signals:
        signals = ["No configured static indicator matched. This does not establish safety."]
    return {
        "classification": priority + " review priority",
        "summary": f"{result['filename']}: {priority} static review priority. Indicators guide investigation; they do not establish malware or safety. The file was not executed.",
        "evidence": signals,
        "mitre_techniques": [],
        "recommended_actions": ["Preserve the original and validate indicators in context.", "Review static evidence and approved hash-only reputation context before deciding on response."],
    }
