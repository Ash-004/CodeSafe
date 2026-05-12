"""SQLite (aiosqlite) cache for spec mining + LLM responses."""
from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any

import aiosqlite

SCHEMA = """
CREATE TABLE IF NOT EXISTS spec_cache (
    artifact TEXT NOT NULL,
    version  TEXT NOT NULL,
    cwe      TEXT NOT NULL,
    json     TEXT NOT NULL,
    ts       REAL NOT NULL,
    PRIMARY KEY (artifact, version, cwe)
);

CREATE TABLE IF NOT EXISTS llm_cache (
    prompt_hash TEXT PRIMARY KEY,
    response    TEXT NOT NULL,
    provider    TEXT NOT NULL,
    model       TEXT NOT NULL,
    tokens_in   INTEGER NOT NULL DEFAULT 0,
    tokens_out  INTEGER NOT NULL DEFAULT 0,
    ts          REAL NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_llm_cache_ts ON llm_cache(ts);
"""


class Cache:
    """Async wrapper. Open per scan; await close() in a finally."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path
        self._conn: aiosqlite.Connection | None = None

    async def open(self) -> None:
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = await aiosqlite.connect(str(self.db_path))
        await self._conn.executescript(SCHEMA)
        await self._conn.commit()

    async def close(self) -> None:
        if self._conn is not None:
            await self._conn.close()
            self._conn = None

    @property
    def conn(self) -> aiosqlite.Connection:
        if self._conn is None:
            raise RuntimeError("Cache not opened; call await cache.open() first")
        return self._conn

    # --- spec cache ---

    async def get_specs(self, artifact: str, version: str, cwe: str) -> list[dict[str, Any]] | None:
        async with self.conn.execute(
            "SELECT json FROM spec_cache WHERE artifact=? AND version=? AND cwe=?",
            (artifact, version, cwe),
        ) as cur:
            row = await cur.fetchone()
        if row is None:
            return None
        return json.loads(row[0])

    async def put_specs(self, artifact: str, version: str, cwe: str, specs: list[dict[str, Any]]) -> None:
        await self.conn.execute(
            "INSERT OR REPLACE INTO spec_cache (artifact, version, cwe, json, ts) VALUES (?, ?, ?, ?, ?)",
            (artifact, version, cwe, json.dumps(specs, sort_keys=True), time.time()),
        )
        await self.conn.commit()

    # --- llm response cache ---

    async def get_llm(self, prompt_hash: str) -> dict[str, Any] | None:
        async with self.conn.execute(
            "SELECT response, provider, model, tokens_in, tokens_out FROM llm_cache WHERE prompt_hash=?",
            (prompt_hash,),
        ) as cur:
            row = await cur.fetchone()
        if row is None:
            return None
        return {
            "response": row[0],
            "provider": row[1],
            "model": row[2],
            "tokens_in": row[3],
            "tokens_out": row[4],
        }

    async def put_llm(
        self,
        prompt_hash: str,
        response: str,
        provider: str,
        model: str,
        tokens_in: int = 0,
        tokens_out: int = 0,
    ) -> None:
        await self.conn.execute(
            "INSERT OR REPLACE INTO llm_cache (prompt_hash, response, provider, model, tokens_in, tokens_out, ts) "
            "VALUES (?, ?, ?, ?, ?, ?, ?)",
            (prompt_hash, response, provider, model, tokens_in, tokens_out, time.time()),
        )
        await self.conn.commit()


__all__ = ["Cache"]
