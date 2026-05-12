"""pom.xml parser tests."""
from __future__ import annotations

from pathlib import Path

from praetor.ir.java.pom import find_poms, parse_pom, parse_repo

FIXTURE = Path(__file__).resolve().parents[3] / "tests" / "fixtures" / "tiny-spring"


def test_parse_tiny_spring_pom() -> None:
    deps = parse_pom(FIXTURE / "pom.xml")
    coords = sorted(d.coordinate for d in deps)
    # spring-boot-starter-web with property-resolved version
    assert "org.springframework.boot:spring-boot-starter-web:3.2.5" in coords
    # jackson-databind has no version on the dep but dependencyManagement provides 2.18.1
    assert "com.fasterxml.jackson.core:jackson-databind:2.18.1" in coords


def test_find_poms_skips_target() -> None:
    files = find_poms(FIXTURE)
    assert len(files) == 1
    assert files[0].name == "pom.xml"


def test_parse_repo_dedup() -> None:
    deps = parse_repo(FIXTURE)
    keys = [(d.group, d.artifact, d.version) for d in deps]
    assert len(keys) == len(set(keys))
