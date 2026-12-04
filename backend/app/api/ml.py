from fastapi import APIRouter, Depends
from pydantic import BaseModel, Field

from ..security.auth import require
from ..detection.anomaly_detector import model_status, score

router = APIRouter(prefix="/api/ml", tags=["machine learning"])


class MLRequest(BaseModel):
    content: str = Field(min_length=1, max_length=200_000)


@router.get("/status", dependencies=[Depends(require("read"))])
def status():
    return model_status()


@router.post("/analyze", dependencies=[Depends(require("operate"))])
def analyze(body: MLRequest):
    return score(body.content)
