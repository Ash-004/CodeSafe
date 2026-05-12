"""FastAPI server — POST /scan, GET /scans/{id}, /healthz, /metrics.

Job store: in-memory. Production deployments should swap to Redis / Postgres.
"""
from __future__ import annotations

import asyncio
import time
import uuid
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import Any

from fastapi import BackgroundTasks, FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse, PlainTextResponse
from pydantic import BaseModel, Field

ScanStatus = str  # "queued" | "running" | "completed" | "failed"


class ScanRequest(BaseModel):
    repo_url: str = Field(..., description="Git URL")
    repo_sha: str | None = None
    config_overrides: dict[str, Any] = Field(default_factory=dict)
    deep_mode: bool = False


class ScanResponse(BaseModel):
    scan_id: str
    status: ScanStatus
    created_at: float
    completed_at: float | None = None
    findings_count: int | None = None
    error: str | None = None
    sarif_path: str | None = None
    manifest_path: str | None = None


@dataclass
class ScanRecord:
    scan_id: str
    request: ScanRequest
    status: ScanStatus = "queued"
    created_at: float = field(default_factory=time.time)
    completed_at: float | None = None
    findings_count: int | None = None
    error: str | None = None
    sarif_path: str | None = None
    manifest_path: str | None = None


# Pipeline callable signature — pluggable so tests inject fakes.
Pipeline = Callable[[ScanRequest], Awaitable[dict[str, Any]]]


class JobStore:
    """In-memory job store. Thread-safe via asyncio lock."""

    def __init__(self) -> None:
        self._jobs: dict[str, ScanRecord] = {}
        self._lock = asyncio.Lock()
        self._totals: dict[str, int] = {"scans_started": 0, "scans_completed": 0, "scans_failed": 0}

    async def put(self, rec: ScanRecord) -> None:
        async with self._lock:
            self._jobs[rec.scan_id] = rec

    async def get(self, scan_id: str) -> ScanRecord | None:
        async with self._lock:
            return self._jobs.get(scan_id)

    async def update(self, scan_id: str, **fields: Any) -> None:
        async with self._lock:
            r = self._jobs.get(scan_id)
            if r is None:
                return
            for k, v in fields.items():
                setattr(r, k, v)

    async def incr(self, key: str) -> None:
        async with self._lock:
            self._totals[key] = self._totals.get(key, 0) + 1

    async def snapshot_totals(self) -> dict[str, int]:
        async with self._lock:
            return dict(self._totals)


def create_app(pipeline: Pipeline | None = None, *, store: JobStore | None = None) -> FastAPI:
    """Factory. pipeline=None → built-in echo stub (useful for smoke tests)."""
    app = FastAPI(title="Praetor", version="0.0.1")
    app.state.store = store or JobStore()
    app.state.pipeline = pipeline or _stub_pipeline

    @app.get("/healthz")
    async def healthz() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/metrics", response_class=PlainTextResponse)
    async def metrics() -> str:
        totals = await app.state.store.snapshot_totals()
        lines = ["# HELP praetor_scans_total Total scans by terminal state.", "# TYPE praetor_scans_total counter"]
        for key, val in totals.items():
            label = key.replace("scans_", "")
            lines.append(f'praetor_scans_total{{state="{label}"}} {val}')
        return "\n".join(lines) + "\n"

    @app.post("/scan", response_model=ScanResponse, status_code=202)
    async def post_scan(req: ScanRequest, bg: BackgroundTasks) -> ScanResponse:
        scan_id = f"scn_{uuid.uuid4().hex[:12]}"
        rec = ScanRecord(scan_id=scan_id, request=req)
        await app.state.store.put(rec)
        await app.state.store.incr("scans_started")
        bg.add_task(_run, app, rec)
        return _to_response(rec)

    @app.get("/scans/{scan_id}", response_model=ScanResponse)
    async def get_scan(scan_id: str) -> ScanResponse:
        rec = await app.state.store.get(scan_id)
        if rec is None:
            raise HTTPException(status_code=404, detail=f"scan {scan_id} not found")
        return _to_response(rec)

    @app.exception_handler(Exception)
    async def _all_errors(request: Request, exc: Exception) -> JSONResponse:
        return JSONResponse(status_code=500, content={"detail": f"{type(exc).__name__}: {exc}"})

    return app


def _to_response(rec: ScanRecord) -> ScanResponse:
    return ScanResponse(
        scan_id=rec.scan_id,
        status=rec.status,
        created_at=rec.created_at,
        completed_at=rec.completed_at,
        findings_count=rec.findings_count,
        error=rec.error,
        sarif_path=rec.sarif_path,
        manifest_path=rec.manifest_path,
    )


async def _run(app: FastAPI, rec: ScanRecord) -> None:
    store: JobStore = app.state.store
    await store.update(rec.scan_id, status="running")
    try:
        out = await app.state.pipeline(rec.request)
        await store.update(
            rec.scan_id,
            status="completed",
            completed_at=time.time(),
            findings_count=int(out.get("findings_count", 0)),
            sarif_path=out.get("sarif_path"),
            manifest_path=out.get("manifest_path"),
        )
        await store.incr("scans_completed")
    except Exception as e:  # noqa: BLE001
        await store.update(
            rec.scan_id, status="failed", completed_at=time.time(), error=f"{type(e).__name__}: {e}",
        )
        await store.incr("scans_failed")


async def _stub_pipeline(_req: ScanRequest) -> dict[str, Any]:
    """No-op default — useful for smoke tests."""
    await asyncio.sleep(0)
    return {"findings_count": 0, "sarif_path": None, "manifest_path": None}


__all__ = [
    "create_app",
    "ScanRequest",
    "ScanResponse",
    "ScanRecord",
    "JobStore",
    "Pipeline",
]
