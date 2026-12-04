from collections import Counter
from datetime import datetime
from ..services.explanations import RECOMMENDATIONS

def correlate(findings: list[dict]) -> dict:
    """Create a transparent attack-chain view from related stored findings.

    A chain now requires at least two findings tied to the same source
    indicator. This avoids grouping unrelated alerts simply because they were
    uploaded at the same time.
    """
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
    related_source, related_count = (sources.most_common(1)[0] if sources else (None, 0))
    related = [item for item in ordered if item.get("source_ip") == related_source] if related_source else []
    scope = related if related_count >= 2 else ordered
    max_severity = "critical" if any(x.get("severity") == "critical" for x in scope) else "high" if any(x.get("severity") == "high" for x in scope) else "medium"
    chain_ready = related_count >= 2
    return {
        "correlation_status": "attack_chain_detected" if chain_ready else "needs_more_evidence",
        "summary": (f"{related_count} finding(s) from {related_source} form a related evidence group. Treat this as a potential incident and validate scope." if chain_ready else f"{len(ordered)} finding(s) were reviewed, but no source has at least two related findings. More evidence is required before declaring an incident."),
        "severity": max_severity,
        "primary_sources": [{"value": ip, "events": count} for ip, count in sources.most_common(5)],
        "mitre_techniques": unique,
        "timeline": timeline,
        "recommended_actions": RECOMMENDATIONS[max_severity],
    }
