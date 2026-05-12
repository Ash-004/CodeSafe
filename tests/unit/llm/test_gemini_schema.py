"""Tests for Gemini schema cleanup helper."""
from __future__ import annotations

from praetor.llm.providers.gemini import _clean_schema_for_gemini


def test_passes_simple_schema_through() -> None:
    s = {"type": "object", "properties": {"x": {"type": "string"}}, "required": ["x"]}
    assert _clean_schema_for_gemini(s) == s


def test_strips_array_type_with_null() -> None:
    s = {"type": ["string", "null"]}
    out = _clean_schema_for_gemini(s)
    assert out["type"] == "string"
    assert out["nullable"] is True


def test_strips_unsupported_keys() -> None:
    s = {
        "type": "object",
        "$schema": "http://json-schema.org/draft-07/schema#",
        "$defs": {"Foo": {"type": "string"}},
        "additionalProperties": False,
        "properties": {"x": {"type": "string"}},
    }
    out = _clean_schema_for_gemini(s)
    assert "$schema" not in out
    assert "$defs" not in out
    assert "additionalProperties" not in out
    assert out["properties"] == {"x": {"type": "string"}}


def test_recurses_into_properties_and_items() -> None:
    s = {
        "type": "object",
        "properties": {
            "names": {"type": "array", "items": {"type": ["string", "null"]}},
            "extra": {"type": ["integer", "null"], "$schema": "x"},
        },
    }
    out = _clean_schema_for_gemini(s)
    assert out["properties"]["names"]["items"] == {"type": "string", "nullable": True}
    assert out["properties"]["extra"] == {"type": "integer", "nullable": True}
