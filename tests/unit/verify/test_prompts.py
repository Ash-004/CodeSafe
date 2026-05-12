"""Phase 5 prompt tests."""
from __future__ import annotations

from pathlib import Path

from praetor.core.models import CandidatePath, PathNode
from praetor.ir.java.pom import Dependency
from praetor.verify.prompts import (
    ProjectContext,
    build_messages,
    build_project_context,
    render_path,
)


def _ctx() -> ProjectContext:
    return ProjectContext(
        repo_root=Path("/tmp/repo"),
        framework_hint="spring",
        dep_summary=["org.springframework:spring-web:6.1.5"],
        file_tree=["src/main/java/Foo.java"],
        readme_excerpt="A small test app.",
    )


def _path(file: str = "X.java") -> CandidatePath:
    return CandidatePath(
        cwe="CWE-89",
        source_node="A.handle()",
        sink_node="java.sql.Statement.executeQuery(java.lang.String)",
        nodes=[
            PathNode(file=file, line=10, qualified_name="A.handle()", code="req.getParameter(\"q\")", kind="source"),
            PathNode(file=file, line=30, qualified_name="A.runQuery()", code="stmt.executeQuery(s)", kind="sink"),
        ],
        found_by="codeql",
    )


def test_render_path_marks_source_and_sink() -> None:
    out = render_path(Path("/tmp/nope"), _path())
    assert "[SOURCE]" in out
    assert "[SINK]" in out
    assert "CWE-89" in out
    assert "executeQuery" in out


def test_build_messages_has_cached_system() -> None:
    msgs = build_messages(_ctx(), _path())
    assert len(msgs) == 2
    assert msgs[0].role == "system"
    assert msgs[0].cache_control == {"type": "ephemeral"}
    assert msgs[1].role == "user"
    assert "Verify this candidate" in msgs[1].content


def test_build_project_context_reads_readme(tmp_path: Path) -> None:
    (tmp_path / "README.md").write_text("hello world")
    (tmp_path / "src" / "main").mkdir(parents=True)
    (tmp_path / "src" / "main" / "Foo.java").write_text("// java")
    ctx = build_project_context(tmp_path, [Dependency("g", "a", "1.0")], framework_hint="spring")
    assert ctx.readme_excerpt == "hello world"
    assert "src/main/Foo.java" in ctx.file_tree
    assert ctx.dep_summary == ["g:a:1.0"]
    rendered = ctx.render_system()
    assert "g:a:1.0" in rendered
    assert "spring" in rendered.lower()
