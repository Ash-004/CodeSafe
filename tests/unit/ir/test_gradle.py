"""Gradle parser tests."""
from __future__ import annotations

from pathlib import Path

from praetor.ir.java.gradle import parse_build_file


def test_parse_build_gradle(tmp_path: Path) -> None:
    f = tmp_path / "build.gradle"
    f.write_text(
        """
plugins { id 'java' }
dependencies {
    implementation 'org.springframework.boot:spring-boot-starter-web:3.2.5'
    implementation "com.fasterxml.jackson.core:jackson-databind:2.18.1"
    api 'commons-io:commons-io:2.15.0'
    testImplementation 'org.junit.jupiter:junit-jupiter:5.11.0'
}
""".strip()
    )
    deps = parse_build_file(f)
    coords = sorted(d.coordinate for d in deps)
    assert "org.springframework.boot:spring-boot-starter-web:3.2.5" in coords
    assert "com.fasterxml.jackson.core:jackson-databind:2.18.1" in coords
    assert "commons-io:commons-io:2.15.0" in coords
    assert "org.junit.jupiter:junit-jupiter:5.11.0" in coords


def test_parse_kts(tmp_path: Path) -> None:
    f = tmp_path / "build.gradle.kts"
    f.write_text(
        """
dependencies {
    implementation("org.springframework.boot:spring-boot-starter-web:3.2.5")
    runtimeOnly("org.postgresql:postgresql:42.7.0")
}
""".strip()
    )
    deps = parse_build_file(f)
    coords = sorted(d.coordinate for d in deps)
    assert "org.springframework.boot:spring-boot-starter-web:3.2.5" in coords
    assert "org.postgresql:postgresql:42.7.0" in coords
