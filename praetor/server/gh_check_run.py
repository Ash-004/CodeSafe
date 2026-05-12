"""check_run lifecycle + SARIF upload to GitHub code-scanning API."""
from __future__ import annotations

import base64
import gzip
import json
from typing import Any

import httpx


async def create_check_run(
    client: httpx.AsyncClient,
    repo_full_name: str,
    head_sha: str,
    *,
    token: str,
    name: str = "Praetor",
) -> dict[str, Any]:
    r = await client.post(
        f"https://api.github.com/repos/{repo_full_name}/check-runs",
        headers=_headers(token),
        json={"name": name, "head_sha": head_sha, "status": "queued"},
    )
    r.raise_for_status()
    return r.json()


async def update_check_run(
    client: httpx.AsyncClient,
    repo_full_name: str,
    check_run_id: int,
    *,
    token: str,
    status: str = "in_progress",
    conclusion: str | None = None,
    title: str | None = None,
    summary: str | None = None,
) -> dict[str, Any]:
    body: dict[str, Any] = {"status": status}
    if conclusion is not None:
        body["conclusion"] = conclusion
    if title or summary:
        body["output"] = {
            "title": title or "Praetor scan",
            "summary": summary or "",
        }
    r = await client.patch(
        f"https://api.github.com/repos/{repo_full_name}/check-runs/{check_run_id}",
        headers=_headers(token),
        json=body,
    )
    r.raise_for_status()
    return r.json()


async def upload_sarif(
    client: httpx.AsyncClient,
    repo_full_name: str,
    sarif_doc: dict[str, Any],
    *,
    token: str,
    commit_sha: str,
    ref: str,
) -> dict[str, Any]:
    """Upload SARIF to /repos/{owner}/{repo}/code-scanning/sarifs.

    Body must be gzip+base64-encoded per GH spec.
    """
    raw = json.dumps(sarif_doc).encode("utf-8")
    encoded = base64.b64encode(gzip.compress(raw)).decode("ascii")
    r = await client.post(
        f"https://api.github.com/repos/{repo_full_name}/code-scanning/sarifs",
        headers=_headers(token),
        json={"commit_sha": commit_sha, "ref": ref, "sarif": encoded, "tool_name": "praetor"},
    )
    r.raise_for_status()
    return r.json()


def conclusion_for(findings_count: int, critical_or_high: int) -> str:
    """Map results to check-run conclusion.

    - any CRITICAL/HIGH → 'failure'
    - any finding at all → 'neutral'
    - none → 'success'
    """
    if critical_or_high > 0:
        return "failure"
    if findings_count > 0:
        return "neutral"
    return "success"


def _headers(token: str) -> dict[str, str]:
    return {
        "Authorization": f"Bearer {token}",
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
    }


__all__ = [
    "create_check_run",
    "update_check_run",
    "upload_sarif",
    "conclusion_for",
]
