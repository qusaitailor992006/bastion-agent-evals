from __future__ import annotations

import os
from typing import List

from fastapi import FastAPI
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from .engine import BastionHarness
from .models import EvalRunReport, ReleaseGatePolicy, SecurityScanRequest, SecurityScanResult

app = FastAPI(
    title="BASTION — Adversarial Red-Teaming & Agent Reliability Eval Engine",
    version="1.0.0",
)

harness = BastionHarness()
STATIC_DIR = os.path.join(os.path.dirname(__file__), "static")
if os.path.isdir(STATIC_DIR):
    app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")


@app.get("/", include_in_schema=False)
def dashboard() -> FileResponse:
    return FileResponse(os.path.join(STATIC_DIR, "index.html"))


@app.get("/health")
def health() -> dict:
    return {"status": "ok", "service": "bastion-agent-evals"}


@app.post("/api/scan", response_model=SecurityScanResult)
def scan_payload(req: SecurityScanRequest) -> SecurityScanResult:
    return harness.firewall.scan(req)


@app.post("/api/evals/run", response_model=EvalRunReport)
def run_suite(policy: ReleaseGatePolicy = ReleaseGatePolicy()) -> EvalRunReport:
    return harness.run_red_team_suite(policy)


@app.get("/api/evals/history", response_model=List[EvalRunReport])
def history(limit: int = 20) -> List[EvalRunReport]:
    return harness.store.list_eval_runs(limit=limit)
