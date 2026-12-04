"""Normalize representative Suricata EVE JSON from the existing ingestion path."""


def normalize_event(data,line):
    from ..detection.rule_engine import Event,_parse_time
    return Event("suricata",line,_parse_time(data.get("timestamp")),data.get("src_ip"),data.get("dest_ip"),
                 str(data.get("dest_port") or "") or None,path=data.get("http",{}).get("url",""),
                 action=data.get("event_type"),host=data.get("host"))
