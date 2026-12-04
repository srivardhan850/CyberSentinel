import csv
from io import StringIO,BytesIO
from fastapi import APIRouter,Depends,Response
from sqlalchemy import select,func
from sqlalchemy.orm import Session
from ..database import get_db
from ..security.auth import require
from ..models import WazuhAlert,EvidenceArtifact,PlaybookRun
from ..intelligence.reputation import provider_configuration
from ..detection.anomaly_detector import model_status
from ..services.metrics import overview

router=APIRouter(prefix="/api")


@router.get("/settings/integrations",dependencies=[Depends(require("admin"))])
def integrations(db: Session=Depends(get_db)):
    return {"threat_intelligence":provider_configuration(),"wazuh":{"mode":"offline exports only","alerts":db.scalar(select(func.count(WazuhAlert.id))) or 0,
        "last_import":db.scalar(select(func.max(WazuhAlert.imported_at))),"live_connection":False},
        "models":{"trained":model_status().get("trained",False)},"evidence_artifacts":db.scalar(select(func.count(EvidenceArtifact.id))) or 0,
        "automation":{"mode":"safe/simulated","pending_approvals":db.scalar(select(func.count(PlaybookRun.id)).where(PlaybookRun.status=="pending_approval")) or 0}}


@router.get("/reports/management",dependencies=[Depends(require("read"))])
def management(db: Session=Depends(get_db)):
    return {"title":"CyberSentinel lab management report","scope":"Current stored totals, not a date-range or production performance report.","overview":overview(db)}


@router.get("/reports/management.csv",dependencies=[Depends(require("read"))])
def management_csv(db: Session=Depends(get_db)):
    data=overview(db);output=StringIO();writer=csv.writer(output);writer.writerow(["metric","value"])
    for key in ("event_count","finding_count","open_alerts","critical_incidents","resolved_cases","open_incidents","analyzed_files","wazuh_alert_count"):writer.writerow([key,data[key]])
    return Response(output.getvalue(),media_type="text/csv",headers={"Content-Disposition":'attachment; filename="cybersentinel-management.csv"'})


@router.get("/reports/management.pdf",dependencies=[Depends(require("read"))])
def management_pdf(db: Session=Depends(get_db)):
    from reportlab.lib.styles import getSampleStyleSheet
    from reportlab.platypus import SimpleDocTemplate,Paragraph,Spacer,Table,TableStyle
    data=overview(db);output=BytesIO();styles=getSampleStyleSheet()
    rows=[["Metric","Count"]]+[[key.replace("_"," ").title(),str(data[key])] for key in ("event_count","finding_count","open_alerts","critical_incidents","resolved_cases","open_incidents","analyzed_files","wazuh_alert_count")]
    table=Table(rows,colWidths=[300,100]);table.setStyle(TableStyle([("GRID",(0,0),(-1,-1),.4,"grey"),("BOTTOMPADDING",(0,0),(-1,-1),9)]))
    SimpleDocTemplate(output,title="CyberSentinel lab management report").build([Paragraph("CyberSentinel AI - Management Report",styles["Title"]),
        Paragraph("Current stored lab totals. Imported samples are not production measurements.",styles["BodyText"]),Spacer(1,16),table,
        Spacer(1,16),Paragraph("Generated (UTC): "+data["generated_at"].isoformat(),styles["BodyText"])])
    return Response(output.getvalue(),media_type="application/pdf",headers={"Content-Disposition":'attachment; filename="cybersentinel-management.pdf"'})
