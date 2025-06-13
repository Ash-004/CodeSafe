import os
import json
import logging
import re
import io
from typing import Set, Optional, Dict, List

try:
    import toml
except ImportError:
    toml = None

logger = logging.getLogger(__name__)

PYTHON_DEP_TO_FRAMEWORK: Dict[str, str] = {
    "flask": "flask",
    "django": "django",
    "fastapi": "fastapi",
    "pyramid": "pyramid",
    "sanic": "sanic",
    "tornado": "tornado",
}

JS_DEP_TO_FRAMEWORK: Dict[str, str] = {
    "react": "react",
    "@angular/core": "angular",
    "vue": "vue",
    "express": "express",
    "next": "nextjs",
    "@nestjs/core": "nestjs",
    "koa": "koa",
    "svelte": "svelte",
}

TECH_TO_SEMGREP_CONFIG: Dict[str, str] = {
    "flask": "p/flask",
    "django": "p/django",
    "react": "p/react",
    "express": "p/express",
    "vue": "p/vue",
    "angular": "p/angular",
    "nextjs": "p/nextjs",
    "fastapi": "p/fastapi",
}


class TechDetector:
    """Detects languages and frameworks in a project directory."""

    MAX_DEPTH = 5
    MAX_FILES_PER_DIR = 100

    def __init__(self):
        self.detected_langs: Set[str] = set()
        self.detected_frameworks: Set[str] = set()
        self._checked_dep_files: Set[str] = set()

    def detect(self, project_root_dir: str) -> Set[str]:
        """Walks the directory, detects languages and frameworks."""
        logger.info(f"Starting tech detection in: {project_root_dir}")
        self.detected_langs = set()
        self.detected_frameworks = set()
        self._checked_dep_files = set()

        if not os.path.isdir(project_root_dir):
            logger.error(f"Provided path is not a valid directory: {project_root_dir}")
            return set()

        for root, dirs, files in os.walk(project_root_dir, topdown=True):

            depth = root[len(project_root_dir) :].count(os.sep)
            if depth >= self.MAX_DEPTH:
                logger.debug(f"Skipping directory due to depth limit: {root}")
                dirs[:] = []
                continue

            dirs[:] = [
                d
                for d in dirs
                if d
                not in [
                    ".git",
                    "node_modules",
                    "venv",
                    ".venv",
                    "__pycache__",
                    ".pytest_cache",
                    "build",
                    "dist",
                ]
            ]

            limited_files = files[: self.MAX_FILES_PER_DIR]
            if len(files) > self.MAX_FILES_PER_DIR:
                logger.debug(
                    f"Limiting files checked in {root} to {self.MAX_FILES_PER_DIR}"
                )

            for filename in limited_files:
                file_path = os.path.join(root, filename)
                self._check_file(file_path)

        logger.info(f"Detected Languages: {self.detected_langs}")
        logger.info(f"Detected Frameworks: {self.detected_frameworks}")
        return self.detected_langs.union(self.detected_frameworks)

    def _read_file_safe(self, file_path: str) -> Optional[str]:
        """Reads a file with error handling for encoding and permissions."""
        try:
            # Use io.open for more control over encoding errors
            with io.open(file_path, "r", encoding="utf-8", errors="ignore") as f:
                return f.read()
        except (FileNotFoundError, PermissionError, OSError) as e:
            logger.warning(f"Could not read file {file_path}: {e}")
            return None
        except Exception as e:  # Catch other potential issues
            logger.warning(
                f"Unexpected error reading file {file_path}: {e}", exc_info=True
            )
            return None

    def _check_file(self, file_path: str):
        """Checks a single file for language or framework indicators."""
        filename = os.path.basename(file_path)
        ext = os.path.splitext(filename)[1].lower()

        if ext == ".py":
            self.detected_langs.add("python")
            if (
                "fastapi" not in self.detected_frameworks
            ):  # Optimization: only read if not already found
                content = self._read_file_safe(file_path)
                if content:
                    # Simple regex to find common FastAPI imports
                    if re.search(
                        r"^\s*(?:import\s+fastapi|from\s+fastapi\s+import\s+(?:\*|\w+|FastAPI))",
                        content,
                        re.MULTILINE,
                    ):
                        logger.info(
                            f"Detected framework 'fastapi' from import statement in {file_path}"
                        )
                        self.detected_frameworks.add("fastapi")
        elif ext in [".js", ".jsx", ".mjs", ".cjs"]:
            self.detected_langs.add("javascript")
        elif ext in [".ts", ".tsx"]:
            self.detected_langs.add("typescript")
            self.detected_langs.add("javascript")
        elif ext == ".vue":
            self.detected_langs.add("javascript")
            self.detected_frameworks.add("vue")

        if filename == "requirements.txt" and file_path not in self._checked_dep_files:
            self._parse_requirements_txt(file_path)
            self._checked_dep_files.add(file_path)
        elif filename == "pyproject.toml" and file_path not in self._checked_dep_files:
            self._parse_pyproject_toml(file_path)
            self._checked_dep_files.add(file_path)
        elif filename == "package.json" and file_path not in self._checked_dep_files:
            self._parse_package_json(file_path)
            self._checked_dep_files.add(file_path)

        if filename == "manage.py":
            self.detected_frameworks.add("django")
        elif filename == "angular.json":
            self.detected_frameworks.add("angular")
        elif filename == "vue.config.js":
            self.detected_frameworks.add("vue")
        elif filename == "next.config.js":
            self.detected_frameworks.add("nextjs")

    def _parse_requirements_txt(self, file_path: str):
        logger.debug(f"Parsing {file_path}")
        content = self._read_file_safe(file_path)
        if content is None:
            return
        try:
            # Split lines carefully, handling different line endings
            for line in content.splitlines():
                line = line.strip()
                if (
                    not line or line.startswith("#") or line.startswith("-")
                ):  # Also skip options
                    continue

                # Improved regex to handle versions, comments, extras more robustly
                # Handles pkg, pkg==1.0, pkg>=1.0, pkg[extra], pkg # comment
                match = re.match(r"^\s*([a-zA-Z0-9_\-\.]+)([<>!=~]=?)?.*?", line)
                if match:
                    dep_name = match.group(1).lower()
                    if dep_name in PYTHON_DEP_TO_FRAMEWORK:
                        framework = PYTHON_DEP_TO_FRAMEWORK[dep_name]
                        # Log only once per framework per file type
                        if framework not in self.detected_frameworks:
                            logger.info(
                                f"Detected framework '{framework}' from dependency '{dep_name}' in {file_path}"
                            )
                        self.detected_frameworks.add(framework)
        except Exception as e:
            # Catch potential errors during line processing/regex
            logger.warning(
                f"Failed to process lines in {file_path}: {e}", exc_info=True
            )

    def _parse_pyproject_toml(self, file_path: str):
        if not toml:
            # Warning already logged during import attempt
            return
        logger.debug(f"Parsing {file_path}")
        # Reading handled by toml.load itself, but wrap in try-except
        try:
            # Use read_file_safe to handle basic read errors first
            content = self._read_file_safe(file_path)
            if content is None:
                return

            data = toml.loads(content)  # Use toml.loads on the string content

            # Combine dependency sections robustly, handling missing sections
            dependencies = (
                data.get("tool", {}).get("poetry", {}).get("dependencies", {})
            )
            dev_dependencies = (
                data.get("tool", {})
                .get("poetry", {})
                .get("group", {})
                .get("dev", {})
                .get("dependencies", {})
            )
            project_dependencies = data.get("project", {}).get("dependencies", [])
            project_optional_dependencies = data.get("project", {}).get(
                "optional-dependencies", {}
            )

            # Ensure keys/values are strings and combine dependencies safely
            all_deps: List[str] = []
            if isinstance(dependencies, dict):
                all_deps.extend([str(k) for k in dependencies.keys()])
            # Handle poetry's newer group structure for dev dependencies
            dev_deps_poetry = (
                data.get("tool", {})
                .get("poetry", {})
                .get("group", {})
                .get("dev", {})
                .get("dependencies", {})
            )
            if isinstance(dev_dependencies, dict):
                all_deps.extend([str(k) for k in dev_dependencies.keys()])
            if isinstance(dev_deps_poetry, dict):
                all_deps.extend([str(k) for k in dev_deps_poetry.keys()])
            if isinstance(project_dependencies, list):
                all_deps.extend([str(d) for d in project_dependencies])

            if isinstance(project_optional_dependencies, dict):
                for group_deps in project_optional_dependencies.values():
                    if isinstance(group_deps, list):
                        all_deps.extend([str(d) for d in group_deps])

            # Remove potential duplicates
            all_deps = list(set(all_deps))

            # Now iterate through the combined list
            for dep_str in all_deps:
                # Use the same robust regex as requirements.txt
                match = re.match(r"^\s*([a-zA-Z0-9_\-\.]+)([<>!=~]=?)?.*?", dep_str)
                if match:
                    dep_name = match.group(1).lower()
                    if dep_name in PYTHON_DEP_TO_FRAMEWORK:
                        framework = PYTHON_DEP_TO_FRAMEWORK[dep_name]
                        if framework not in self.detected_frameworks:
                            logger.info(
                                f"Detected framework '{framework}' from dependency '{dep_name}' in {file_path}"
                            )
                        self.detected_frameworks.add(framework)

        except toml.TomlDecodeError as e:
            logger.warning(f"Failed to parse TOML file {file_path}: {e}")
        except Exception as e:
            logger.warning(f"Unexpected error parsing {file_path}: {e}", exc_info=True)

    def _parse_package_json(self, file_path: str):
        logger.debug(f"Parsing {file_path}")
        content = self._read_file_safe(file_path)
        if content is None:
            return
        try:
            data = json.loads(content)
            if not isinstance(data, dict):
                logger.warning(
                    f"Invalid JSON structure in {file_path}, expected a dictionary."
                )
                return

            all_deps = {}
            # Safely get dependencies, handling potential non-dict values
            deps = data.get("dependencies", {})
            dev_deps = data.get("devDependencies", {})
            peer_deps = data.get("peerDependencies", {})
            if isinstance(deps, dict):
                all_deps.update(deps)
            if isinstance(dev_deps, dict):
                all_deps.update(dev_deps)
            if isinstance(peer_deps, dict):
                all_deps.update(peer_deps)

            for dep_name in all_deps.keys():
                # Ensure dep_name is a string before lowercasing
                if not isinstance(dep_name, str):
                    continue
                dep_name_lower = dep_name.lower()
                if dep_name_lower in JS_DEP_TO_FRAMEWORK:
                    framework = JS_DEP_TO_FRAMEWORK[dep_name_lower]
                    if framework not in self.detected_frameworks:
                        logger.info(
                            f"Detected framework '{framework}' from dependency '{dep_name}' in {file_path}"
                        )
                    self.detected_frameworks.add(framework)

                    # Add React if Next.js is detected
                    if (
                        framework == "nextjs"
                        and "react" not in self.detected_frameworks
                    ):
                        logger.info(
                            f"Implicitly detected 'react' due to 'nextjs' in {file_path}"
                        )
                        self.detected_frameworks.add("react")

        except json.JSONDecodeError as e:
            logger.warning(f"Failed to parse JSON file {file_path}: {e}")
        except Exception as e:
            logger.warning(f"Unexpected error parsing {file_path}: {e}", exc_info=True)

    def get_semgrep_configs(self) -> List[str]:
        configs = []
        for tech in self.detected_frameworks:
            if tech in TECH_TO_SEMGREP_CONFIG:
                configs.append(TECH_TO_SEMGREP_CONFIG[tech])
        return configs


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    detector = TechDetector()

    test_dir = "temp_tech_detect_test"
    os.makedirs(os.path.join(test_dir, "subdir"), exist_ok=True)
    with open(os.path.join(test_dir, "main.py"), "w") as f:
        f.write("import flask\nprint('hello')")
    with open(os.path.join(test_dir, "requirements.txt"), "w") as f:
        f.write("Flask>=1.0\nrequests")
    with open(os.path.join(test_dir, "package.json"), "w") as f:
        f.write('{"dependencies": {"react": "^18.0.0"}}')
    with open(os.path.join(test_dir, "subdir", "component.jsx"), "w") as f:
        f.write("import React from 'react';")

    detected_tech = detector.detect(test_dir)
    print(f"\nDetected Tech: {detected_tech}")

    import shutil

    shutil.rmtree(test_dir)
