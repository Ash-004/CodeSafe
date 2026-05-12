"""OSV.dev v1/query client — presence-only SCA.

No API key needed. Concurrency capped at 16. tenacity retries on 5xx.
"""
from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
from typing import Any

import httpx
from tenacity import (
    AsyncRetrying,
    retry_if_exception_type,
    stop_after_attempt,
    wait_exponential,
)

from praetor.ir.java.pom import Dependency

OSV_URL = "https://api.osv.dev/v1/query"
DEFAULT_CONCURRENCY = 16
DEFAULT_TIMEOUT_S = 30.0


@dataclass(frozen=True)
class OSVHit:
    """Single vulnerability hit from OSV for a (package, version) pair."""

    osv_id: str            # GHSA-... / CVE-... / OSV-...
    summary: str
    aliases: tuple[str, ...] = ()
    severity_score: str = ""   # CVSS v3 / v4 vector or "n/a"
    severity_label: str = ""   # CRITICAL / HIGH / MEDIUM / LOW / INFO
    cwes: tuple[str, ...] = ()
    references: tuple[str, ...] = ()
    fixed_in: tuple[str, ...] = ()
    raw: dict[str, Any] = field(default_factory=dict, hash=False, compare=False)


class OSVClient:
    def __init__(
        self,
        client: httpx.AsyncClient | None = None,
        ecosystem: str = "Maven",
        concurrency: int = DEFAULT_CONCURRENCY,
        timeout_s: float = DEFAULT_TIMEOUT_S,
    ) -> None:
        self.ecosystem = ecosystem
        self.timeout_s = timeout_s
        self._owns_client = client is None
        self._client = client or httpx.AsyncClient(timeout=timeout_s)
        self._sem = asyncio.Semaphore(concurrency)

    async def aclose(self) -> None:
        if self._owns_client:
            await self._client.aclose()

    async def __aenter__(self) -> "OSVClient":
        return self

    async def __aexit__(self, *exc: Any) -> None:
        await self.aclose()

    async def query_one(self, dep: Dependency) -> list[OSVHit]:
        if not dep.version or dep.version in {"unknown", ""}:
            return []
        body = {
            "package": {
                "name": f"{dep.group}:{dep.artifact}",
                "ecosystem": self.ecosystem,
            },
            "version": dep.version,
        }
        async with self._sem:
            async for attempt in AsyncRetrying(
                wait=wait_exponential(multiplier=2, max=30),
                stop=stop_after_attempt(4),
                retry=retry_if_exception_type((httpx.HTTPStatusError, httpx.TransportError)),
                reraise=True,
            ):
                with attempt:
                    r = await self._client.post(OSV_URL, json=body)
                    if r.status_code >= 500:
                        r.raise_for_status()
                    if r.status_code >= 400:
                        return []
                    payload = r.json()
            return _parse_response(payload)

    async def query_many(self, deps: list[Dependency]) -> dict[str, list[OSVHit]]:
        if not deps:
            return {}
        async with asyncio.TaskGroup() as tg:
            tasks = {d.coordinate: tg.create_task(self.query_one(d)) for d in deps}
        return {coord: t.result() for coord, t in tasks.items()}


def _parse_response(payload: dict[str, Any]) -> list[OSVHit]:
    hits: list[OSVHit] = []
    for v in payload.get("vulns", []) or []:
        sev_vec, sev_label = _severity(v)
        hits.append(
            OSVHit(
                osv_id=v.get("id", ""),
                summary=v.get("summary", "") or v.get("details", "")[:300],
                aliases=tuple(v.get("aliases", []) or ()),
                severity_score=sev_vec,
                severity_label=sev_label,
                cwes=tuple(_extract_cwes(v)),
                references=tuple(r.get("url", "") for r in (v.get("references") or [])),
                fixed_in=tuple(_fixed_versions(v)),
                raw=v,
            )
        )
    return hits


def _severity(v: dict[str, Any]) -> tuple[str, str]:
    """Returns (cvss_vector_or_score, severity_label)."""
    sev_list = v.get("severity") or []
    if sev_list and isinstance(sev_list, list):
        score = sev_list[0].get("score", "")
        return score, _label_from_score(score)
    db_specific = v.get("database_specific") or {}
    label = db_specific.get("severity", "")
    return "", str(label).upper() or "INFO"


def _label_from_score(score: str) -> str:
    # Heuristic — CVSS vector strings begin with CVSS:3.1/AV:N/...; we read numeric "/B:" via parse libs.
    # For presence-only we keep it cheap: rely on database_specific.severity when present, else INFO.
    if "/AV:" in score and "/AC:" in score:
        # No numeric score in vector; mark UNKNOWN.
        return "INFO"
    try:
        f = float(score)
    except ValueError:
        return "INFO"
    if f >= 9.0:
        return "CRITICAL"
    if f >= 7.0:
        return "HIGH"
    if f >= 4.0:
        return "MEDIUM"
    if f > 0.0:
        return "LOW"
    return "INFO"


def _extract_cwes(v: dict[str, Any]) -> list[str]:
    db = v.get("database_specific") or {}
    cwes = db.get("cwe_ids") or db.get("cweIds") or []
    return [str(c) for c in cwes]


def _fixed_versions(v: dict[str, Any]) -> list[str]:
    out: list[str] = []
    for aff in v.get("affected", []) or []:
        for r in aff.get("ranges", []) or []:
            for e in r.get("events", []) or []:
                fix = e.get("fixed")
                if fix:
                    out.append(str(fix))
    return out


__all__ = ["OSVClient", "OSVHit", "OSV_URL"]
