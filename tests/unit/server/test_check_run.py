"""check_run + SARIF upload tests using httpx.MockTransport."""
from __future__ import annotations

import base64
import gzip
import json

import httpx
import pytest

from praetor.server.gh_check_run import (
    conclusion_for,
    create_check_run,
    update_check_run,
    upload_sarif,
)


def test_conclusion_for_levels() -> None:
    assert conclusion_for(0, 0) == "success"
    assert conclusion_for(3, 0) == "neutral"
    assert conclusion_for(3, 1) == "failure"
    assert conclusion_for(100, 100) == "failure"


@pytest.mark.asyncio
async def test_create_check_run_sends_correct_body() -> None:
    captured: dict = {}

    async def handler(request: httpx.Request) -> httpx.Response:
        captured["url"] = str(request.url)
        captured["headers"] = dict(request.headers)
        captured["body"] = json.loads(request.content)
        return httpx.Response(200, json={"id": 999, "status": "queued"})

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as c:
        out = await create_check_run(c, "octo/cat", "abc", token="t")
    assert out["id"] == 999
    assert "octo/cat/check-runs" in captured["url"]
    assert captured["body"] == {"name": "Praetor", "head_sha": "abc", "status": "queued"}
    assert captured["headers"]["authorization"] == "Bearer t"


@pytest.mark.asyncio
async def test_update_check_run_completed() -> None:
    captured: dict = {}

    async def handler(request: httpx.Request) -> httpx.Response:
        captured["body"] = json.loads(request.content)
        return httpx.Response(200, json={"status": "completed"})

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as c:
        await update_check_run(c, "o/r", 1, token="t", status="completed", conclusion="failure", title="x", summary="y")
    assert captured["body"]["status"] == "completed"
    assert captured["body"]["conclusion"] == "failure"
    assert captured["body"]["output"]["title"] == "x"


@pytest.mark.asyncio
async def test_upload_sarif_gzip_b64_encoded() -> None:
    captured: dict = {}

    async def handler(request: httpx.Request) -> httpx.Response:
        captured["body"] = json.loads(request.content)
        return httpx.Response(202, json={"id": "abc"})

    sarif = {"version": "2.1.0", "runs": [{"results": []}]}
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as c:
        out = await upload_sarif(c, "o/r", sarif, token="t", commit_sha="sha", ref="refs/heads/main")
    assert out["id"] == "abc"
    assert captured["body"]["tool_name"] == "praetor"
    decoded = gzip.decompress(base64.b64decode(captured["body"]["sarif"]))
    assert json.loads(decoded) == sarif
