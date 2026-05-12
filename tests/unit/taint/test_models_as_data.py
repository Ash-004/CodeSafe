"""models_as_data tests."""
from __future__ import annotations

from pathlib import Path

import yaml

from praetor.core.models import Spec
from praetor.taint.models_as_data import (
    CWE_TO_KIND,
    build_extensions,
    parse_api,
    write_extension_yaml,
    write_qlpack_yaml,
)


def test_parse_api_simple() -> None:
    p = parse_api("java.sql.Statement.executeQuery(java.lang.String)")
    assert p == ("java.sql", "Statement", "executeQuery", "(java.lang.String)")


def test_parse_api_no_args() -> None:
    p = parse_api("java.io.ObjectInputStream.readObject()")
    assert p == ("java.io", "ObjectInputStream", "readObject", "()")


def test_parse_api_constructor() -> None:
    p = parse_api("java.io.FileInputStream.<init>(java.lang.String)")
    assert p == ("java.io", "FileInputStream", "<init>", "(java.lang.String)")


def test_parse_api_invalid() -> None:
    assert parse_api("not.a.method") is None
    assert parse_api("") is None


def test_build_extensions_source() -> None:
    specs = [
        Spec(
            api="javax.servlet.http.HttpServletRequest.getParameter(java.lang.String)",
            kind="source", args=[], cwe="CWE-89", confidence=0.9, source="mined",
        )
    ]
    ext = build_extensions(specs)
    assert "sourceModel" in ext
    row = ext["sourceModel"][0]
    assert row[0] == "javax.servlet.http"
    assert row[1] == "HttpServletRequest"
    assert row[3] == "getParameter"
    assert "ReturnValue" in row
    assert "remote" in row


def test_build_extensions_sink_kind_per_cwe() -> None:
    specs = [
        Spec(
            api="java.sql.Statement.executeQuery(java.lang.String)",
            kind="sink", args=[0], cwe="CWE-89", confidence=0.95, source="mined",
        )
    ]
    ext = build_extensions(specs)
    assert "sinkModel" in ext
    row = ext["sinkModel"][0]
    assert "Argument[0]" in row
    assert "sql-injection" in row


def test_build_extensions_low_confidence_filtered() -> None:
    specs = [
        Spec(
            api="java.sql.Statement.executeQuery(java.lang.String)",
            kind="sink", args=[0], cwe="CWE-89", confidence=0.3, source="mined",
        )
    ]
    assert build_extensions(specs) == {}


def test_build_extensions_pattern_cwe_dropped() -> None:
    """CWE-327 has no taint kind mapping → ext rows skipped (pattern bug, BFS handles)."""
    specs = [
        Spec(
            api="javax.crypto.Cipher.getInstance(java.lang.String)",
            kind="sink", args=[0], cwe="CWE-327", confidence=0.95, source="mined",
        )
    ]
    assert build_extensions(specs) == {}
    assert "CWE-327" not in CWE_TO_KIND


def test_write_yaml_round_trip(tmp_path: Path) -> None:
    specs = [
        Spec(api="java.sql.Statement.executeQuery(java.lang.String)", kind="sink", args=[0], cwe="CWE-89", confidence=0.95, source="mined"),
        Spec(api="javax.servlet.http.HttpServletRequest.getParameter(java.lang.String)", kind="source", args=[], cwe="CWE-89", confidence=0.9, source="mined"),
    ]
    write_qlpack_yaml(tmp_path)
    yml_path = write_extension_yaml(specs, tmp_path)
    assert yml_path.exists()
    parsed = yaml.safe_load(yml_path.read_text())
    assert "extensions" in parsed
    extensibles = {e["addsTo"]["extensible"] for e in parsed["extensions"]}
    assert {"sourceModel", "sinkModel"}.issubset(extensibles)
    pack = yaml.safe_load((tmp_path / "qlpack.yml").read_text())
    assert pack["library"] is True
    assert pack["extensionTargets"] == {"codeql/java-all": "*"}
