"""Safe, explainable enrichment and correlation helpers.

These functions deliberately use transparent heuristics.  They are not a
replacement for reputation services, a sandbox, or a human analyst.
"""
from collections import Counter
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
        "mitre": {"id": finding.get("mitre_id"), "name": finding.get("mitre_name")},
    }


def indicator_reputation(value: str, kind: str = "auto") -> dict:
    """Local, privacy-preserving enrichment—not an external reputation claim."""
    suspicious_markers = (".exe", ".dll", "powershell", "cmd", "malware", "evil")
    score = 65 if any(marker in value.lower() for marker in suspicious_markers) else 15
    return {
        "indicator": value,
        "type": kind,
        "reputation": "suspicious" if score >= 50 else "unknown",
        "risk_score": score,
        "source": "CyberSentinel local heuristic",
        "note": "No external threat-intelligence lookup was performed. Verify with an approved provider before blocking.",
    }


def correlate(findings: list[dict]) -> dict:
    """Create a transparent attack-chain view from stored findings."""
    ordered = sorted(findings, key=lambda item: str(item.get("created_at", "")))
    techniques = []
    timeline = []
    sources = Counter()
    for item in ordered:
        if item.get("source_ip"):
            sources[item["source_ip"]] += 1
        if item.get("mitre_id"):
            techniques.append({"id": item["mitre_id"], "name": item.get("mitre_name")})
        timeline.append({
            "time": item.get("created_at") or datetime.utcnow().isoformat(),
            "event": item.get("title"),
            "severity": item.get("severity"),
            "source": item.get("source_ip") or "unknown",
        })
    unique = list({technique["id"]: technique for technique in techniques}.values())
    shared_sources = [
        {"value": ip, "finding_count": count, "signal": "same source indicator"}
        for ip, count in sources.items()
        if count > 1
    ]
    signals = shared_sources[:]
    if len(unique) > 1:
        signals.append({"signal": "multiple MITRE techniques in one evidence set", "technique_count": len(unique)})
    max_severity = "critical" if any(x.get("severity") == "critical" for x in ordered) else "high" if any(x.get("severity") == "high" for x in ordered) else "medium"
    chain_ready = len(ordered) >= 2 or any(x.get("severity") == "high" for x in ordered)
    return {
        "correlation_status": "attack_chain_detected" if chain_ready else "needs_more_evidence",
        "summary": f"{len(ordered)} related security finding(s) were reviewed. " + ("Treat this as a potential incident and validate scope." if chain_ready else "More evidence is required before declaring an incident."),
        "severity": max_severity,
        "primary_sources": [{"value": ip, "events": count} for ip, count in sources.most_common(5)],
        "mitre_techniques": unique,
        "correlation_signals": signals,
        "timeline": timeline,
        "recommended_actions": RECOMMENDATIONS[max_severity],
    }


def summarize_static_file(result: dict) -> dict:
    score = result["threat_score"]
    filename = result["filename"]
    extension = filename.rsplit(".", 1)[-1].lower() if "." in filename else "unknown"
    signals = []
    if extension in {"exe", "dll", "js", "vbs", "ps1", "bat"}:
        signals.append("The file type can contain executable or script code.")
    if float(result["entropy"]) > 7.2:
        signals.append("High entropy can indicate packing, compression, or encryption.")
    if not signals:
        signals.append("No high-risk static signal was identified from filename and entropy alone.")
    label = "high-risk suspicious file" if score >= 40 else "file requiring review" if score >= 15 else "low-risk file based on limited static checks"
    return {
        "classification": label,
        "summary": f"{filename} is a {label}. This conclusion uses static metadata only; the file was not executed.",
        "evidence": signals,
        "mitre_techniques": [{"id": "T1204", "name": "User Execution"}] if extension in {"exe", "dll", "js", "vbs", "ps1", "bat"} else [],
        "recommended_actions": RECOMMENDATIONS["high" if score >= 40 else "medium" if score >= 15 else "low"],
    }
