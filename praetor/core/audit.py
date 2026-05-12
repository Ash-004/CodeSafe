"""Append-only JSONL audit log of every LLM call.

One line per call: {ts, scan_id, stage, provider, model, prompt_hash, response_hash,
tokens_in, tokens_out, cached}.
"""
from __future__ import annotations

import asyncio
import hashlib
import json
import time
from pathlib import Path
from typing import Any


def hash_str(s: str) -> str:
    return hashlib.sha256(s.encode("utf-8")).hexdigest()


class AuditLog:
    """Async-safe append-only writer. Use as `async with AuditLog(path) as log:`."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self._lock = asyncio.Lock()

    async def __aenter__(self) -> "AuditLog":
        self.path.parent.mkdir(parents=True, exist_ok=True)
        return self

    async def __aexit__(self, *exc: Any) -> None:
        return None

    async def record_llm_call(
        self,
        *,
        scan_id: str,
        stage: str,
        provider: str,
        model: str,
        prompt: str,
        response: str,
        tokens_in: int = 0,
        tokens_out: int = 0,
        cached: bool = False,
    ) -> None:
        record = {
            "ts": time.time(),
            "scan_id": scan_id,
            "stage": stage,
            "provider": provider,
            "model": model,
            "prompt_hash": hash_str(prompt),
            "response_hash": hash_str(response),
            "tokens_in": tokens_in,
            "tokens_out": tokens_out,
            "cached": cached,
        }
        line = json.dumps(record, sort_keys=True) + "\n"
        async with self._lock:
            # synchronous append is fine; release of GIL during write keeps it short
            with open(self.path, "a", encoding="utf-8") as fh:
                fh.write(line)


__all__ = ["AuditLog", "hash_str"]
