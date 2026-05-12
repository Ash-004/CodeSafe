"""Audit-log tests."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from praetor.core.audit import AuditLog, hash_str


@pytest.mark.asyncio
async def test_audit_appends_one_line_per_call(tmp_audit: Path) -> None:
    async with AuditLog(tmp_audit) as log:
        await log.record_llm_call(
            scan_id="s1",
            stage="spec",
            provider="anthropic",
            model="opus",
            prompt="hello",
            response="world",
            tokens_in=5,
            tokens_out=10,
        )
        await log.record_llm_call(
            scan_id="s1",
            stage="verify",
            provider="openai",
            model="gpt-4o",
            prompt="another",
            response="response",
            cached=True,
        )

    lines = tmp_audit.read_text().strip().split("\n")
    assert len(lines) == 2
    rec0 = json.loads(lines[0])
    assert rec0["scan_id"] == "s1"
    assert rec0["stage"] == "spec"
    assert rec0["prompt_hash"] == hash_str("hello")
    assert rec0["response_hash"] == hash_str("world")
    assert rec0["tokens_in"] == 5
    assert rec0["cached"] is False

    rec1 = json.loads(lines[1])
    assert rec1["cached"] is True
    assert rec1["provider"] == "openai"


def test_hash_str_deterministic() -> None:
    assert hash_str("x") == hash_str("x")
    assert hash_str("x") != hash_str("y")
