"""Preserve technique mappings supported by findings; do not infer extra coverage."""


def finding_technique(finding):
    return {"id":finding.get("mitre_id"),"name":finding.get("mitre_name")}


def technique_coverage(rows):
    heatmap={}
    for technique_id,name,severity,count in rows:
        cell=heatmap.setdefault(technique_id,{"id":technique_id,"name":name,"count":0,"severity_counts":{}})
        cell["count"]+=count
        cell["severity_counts"][severity]=cell["severity_counts"].get(severity,0)+count
        if not cell["name"] and name:cell["name"]=name
    return sorted(heatmap.values(),key=lambda item:item["count"],reverse=True)
