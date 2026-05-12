"""FastAPI app tests via TestClient."""
from __future__ import annotations

import asyncio
import time

import pytest
from fastapi.testclient import TestClient

from praetor.server.app import ScanRequest, create_app


async def _fake_pipeline(req: ScanRequest) -> dict:
    await asyncio.sleep(0)
    return {"findings_count": 3, "sarif_path": "/tmp/out.sarif", "manifest_path": "/tmp/manifest.json"}


async def _failing_pipeline(req: ScanRequest) -> dict:
    raise RuntimeError("boom")


def test_healthz() -> None:
    app = create_app()
    with TestClient(app) as c:
        r = c.get("/healthz")
    assert r.status_code == 200
    assert r.json() == {"status": "ok"}


def test_metrics_returns_prom() -> None:
    app = create_app()
    with TestClient(app) as c:
        r = c.get("/metrics")
    assert r.status_code == 200
    assert "praetor_scans_total" in r.text


def test_post_scan_runs_pipeline() -> None:
    app = create_app(pipeline=_fake_pipeline)
    with TestClient(app) as c:
        r = c.post("/scan", json={"repo_url": "https://x/y", "deep_mode": False})
        assert r.status_code == 202
        scan_id = r.json()["scan_id"]

        # Poll until completed
        for _ in range(50):
            time.sleep(0.02)
            s = c.get(f"/scans/{scan_id}").json()
            if s["status"] == "completed":
                break
        else:
            pytest.fail("scan never completed")
    assert s["findings_count"] == 3
    assert s["sarif_path"].endswith(".sarif")


def test_post_scan_handles_pipeline_failure() -> None:
    app = create_app(pipeline=_failing_pipeline)
    with TestClient(app) as c:
        r = c.post("/scan", json={"repo_url": "https://x/y"})
        scan_id = r.json()["scan_id"]
        for _ in range(50):
            time.sleep(0.02)
            s = c.get(f"/scans/{scan_id}").json()
            if s["status"] in {"completed", "failed"}:
                break
    assert s["status"] == "failed"
    assert "boom" in (s["error"] or "")


def test_get_unknown_scan_returns_404() -> None:
    app = create_app()
    with TestClient(app) as c:
        r = c.get("/scans/scn_nope")
    assert r.status_code == 404
