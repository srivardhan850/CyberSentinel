"""Application bootstrap. HTTP routes and business services live in packages."""
from contextlib import asynccontextmanager
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from .config import ROOT_DIR, cors_origins
from .database import Base, engine, SessionLocal
from .services.realtime import manager
from .api import auth, access, collection, ml, intelligence, logs, alerts, files, incidents, reports, dashboard, evidence, forensics, soar, siem, soc

@asynccontextmanager
async def lifespan(app):
    manager.session_factory = SessionLocal
    Base.metadata.create_all(bind=engine)
    from .soar.engine import seed_default
    with SessionLocal() as db:
        seed_default(db)
    yield

app = FastAPI(title="CyberSentinel AI", version="0.3.0", description="Explainable, safe SOC learning lab", lifespan=lifespan)
app.add_middleware(CORSMiddleware, allow_origins=cors_origins(), allow_credentials=False,
                   allow_methods=["GET","POST","OPTIONS"], allow_headers=["Content-Type","Authorization"])
for routes in (auth,access,collection,ml,intelligence,logs,alerts,files,incidents,reports,dashboard,evidence,forensics,soar,siem,soc):
    app.include_router(routes.router)
frontend_dist = ROOT_DIR / "frontend" / "dist"
if frontend_dist.exists():
    app.mount("/",StaticFiles(directory=str(frontend_dist),html=True),name="frontend")
