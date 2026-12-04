"""Shared paths and environment configuration; secrets are never serialized."""
import os
from pathlib import Path
ROOT_DIR = Path(__file__).resolve().parents[2]
DATABASE_URL = os.getenv("DATABASE_URL", "sqlite:///./data/cybershield.db")
def cors_origins():
    return [v.strip() for v in os.getenv("CORS_ORIGINS", "http://localhost:5173,http://127.0.0.1:5173").split(",") if v.strip()]
