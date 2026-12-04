"""Reproducible single-client lab evaluation; never touches the configured application DB."""
import argparse,hashlib,json,os,platform,subprocess,sys,tempfile,time
from datetime import datetime,timezone
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"backend"))


def distribution(values):
    import numpy as np
    return {"samples":len(values),"median_ms":float(np.median(values)),"p95_ms":float(np.percentile(values,95)),"min_ms":min(values),"max_ms":max(values)} if values else {"samples":0}


def run(output,repeats):
    with tempfile.TemporaryDirectory(prefix="cybersentinel-evaluation-") as temporary:
        scratch=Path(temporary)
        os.environ.update(DATABASE_URL="sqlite:///"+str(scratch/"evaluation.sqlite"),ML_MODEL_DIR=str(scratch/"models"),
                          EVIDENCE_VAULT_DIR=str(scratch/"evidence"),ENABLE_EMAIL_NOTIFICATIONS="false",TI_ENABLED_PROVIDERS="")
        from app.train_models import train,load_dataset,physical_memory
        dataset=ROOT/"datasets/synthetic_windows.jsonl"
        ml=train(dataset,scratch/"models",output/"ml_evaluation.json")
        from app.main import app
        from app.database import SessionLocal,engine
        from app.models import User
        from app.security.auth import hasher
        from fastapi.testclient import TestClient
        import fastapi,sqlalchemy,sklearn,numpy
        rows=[r for r in load_dataset(dataset) if r["id"] in ml["test_ids"]]
        api_times=[];latencies=[];events=alerts=0;ids=[]
        with TestClient(app) as client:
            with SessionLocal() as db:
                db.add(User(username="benchmark_analyst",role="soc_analyst",password_hash=hasher.hash("Synthetic benchmark credential only 123!")));db.commit()
            login=client.post("/api/auth/login",json={"username":"benchmark_analyst","password":"Synthetic benchmark credential only 123!"})
            login.raise_for_status();headers={"Authorization":"Bearer "+login.json()["access_token"]}
            # Warm model loading and ASGI startup separately; not included in measured requests.
            for row in rows[:3]:client.post("/api/logs/analyze",headers=headers,json={"content":row["content"]}).raise_for_status()
            started=time.perf_counter()
            for _ in range(repeats):
                for row in rows:
                    begin=time.perf_counter()
                    response=client.post("/api/logs/analyze",headers=headers,json={"content":row["content"]})
                    elapsed=(time.perf_counter()-begin)*1000
                    response.raise_for_status();data=response.json()
                    api_times.append(elapsed);events+=data["events_processed"];alerts+=data["findings_created"];ids.append(row["id"])
                    delay=data["processing"]["ingestion_to_persisted_alert_ms"]
                    if delay is not None:latencies.append(delay)
            wall=time.perf_counter()-started
            queries={}
            for route in ("/api/dashboard/overview","/api/events/search?limit=50","/api/alerts/search?limit=50"):
                samples=[]
                client.get(route,headers=headers).raise_for_status()
                for _ in range(20):
                    begin=time.perf_counter();response=client.get(route,headers=headers);duration=(time.perf_counter()-begin)*1000
                    response.raise_for_status();samples.append(duration)
                queries[route]=distribution(samples)
        engine.dispose()
        revision=subprocess.run(["git","rev-parse","HEAD"],cwd=ROOT,capture_output=True,text=True)
        status=subprocess.run(["git","status","--porcelain"],cwd=ROOT,capture_output=True,text=True)
        report={"evaluated_at_utc":datetime.now(timezone.utc).isoformat(),"git_head":revision.stdout.strip(),"working_tree_dirty":bool(status.stdout.strip()),
            "source_sha256":{str(path.relative_to(ROOT)).replace("\\","/"):hashlib.sha256(path.read_bytes()).hexdigest()
                for path in sorted([*(ROOT/"backend/app").rglob("*.py"),*(ROOT/"benchmarks").glob("*.py"),ROOT/"backend/requirements.txt",ROOT/"backend/requirements-dev.txt",ROOT/"datasets/generate_synthetic.py"])},
            "dataset_sha256":hashlib.sha256(dataset.read_bytes()).hexdigest(),"workload_ids":ids,"repeats":repeats,
            "environment":{**ml["environment"],"machine_architecture":platform.machine(),"fastapi":fastapi.__version__,"sqlalchemy":sqlalchemy.__version__,"database":"temporary file-backed SQLite","client":"in-process FastAPI TestClient","concurrent_clients":1,"ml_preview":"trained synthetic models enabled"},
            "ingestion":{"requests":len(api_times),"events":events,"alerts":alerts,"wall_seconds":wall,"events_per_second":events/wall,"request_time":distribution(api_times)},
            "detection_latency":distribution(latencies),"api_response_times":queries,
            "methodology":"Fixed held-out scenario windows in dataset order; three warm-up requests excluded; repeat sequentially. Throughput uses total normalized events / measured request-loop wall time including authentication, DB persistence, rule processing, ML preview and response serialization. Detection delay is route handler entry after validation to batch commit for requests emitting at least one alert. API timings are in-process client wall times.",
            "limitations":["Synthetic smoke benchmark, not production capacity or real-world accuracy.","Detection latency excludes network transfer, authentication, source clock delay and collector scheduling; one measurement per alert-producing request, not per finding.","In-process API times exclude TCP/TLS/reverse-proxy overhead. Single client; no concurrency, sustained load, cold start or external service benchmarking.","Warm-up records remain in the isolated database; repeated windows intentionally create additional events and alerts.","Hardware RAM is total physical memory, not allocated/available memory. CPU model may be unavailable. Background load and power settings are uncontrolled.","Working tree is identified as dirty until changes are committed; results do not represent the base commit alone."]}
        (output/"performance.json").write_text(json.dumps(report,indent=2),encoding="utf-8")
        print(json.dumps({"ingestion":report["ingestion"],"detection_latency":report["detection_latency"],"api_response_times":queries},indent=2))


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument("--output",type=Path,default=ROOT/"benchmarks");parser.add_argument("--repeats",type=int,default=3)
    args=parser.parse_args()
    if not 1<=args.repeats<=20:parser.error("repeats must be 1–20")
    args.output.mkdir(parents=True,exist_ok=True);run(args.output.resolve(),args.repeats)
