import os
import json
import logging
import re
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
    'flask': 'p/flask',
    'django': 'p/django',
    'react': 'p/react',
    'express': 'p/express',
    'vue': 'p/vue',
    'angular': 'p/angular',
    'nextjs': 'p/nextjs',
    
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
            
            depth = root[len(project_root_dir):].count(os.sep)
            if depth >= self.MAX_DEPTH:
                logger.debug(f"Skipping directory due to depth limit: {root}")
                dirs[:] = [] 
                continue

            
            dirs[:] = [d for d in dirs if d not in ['.git', 'node_modules', 'venv', '.venv', '__pycache__', '.pytest_cache', 'build', 'dist']]

            limited_files = files[:self.MAX_FILES_PER_DIR]
            if len(files) > self.MAX_FILES_PER_DIR:
                 logger.debug(f"Limiting files checked in {root} to {self.MAX_FILES_PER_DIR}")

            for filename in limited_files:
                file_path = os.path.join(root, filename)
                self._check_file(file_path)

        logger.info(f"Detected Languages: {self.detected_langs}")
        logger.info(f"Detected Frameworks: {self.detected_frameworks}")
        return self.detected_langs.union(self.detected_frameworks)

    def _check_file(self, file_path: str):
        """Checks a single file for language or framework indicators."""
        filename = os.path.basename(file_path)
        ext = os.path.splitext(filename)[1].lower()

        
        if ext == '.py':
            self.detected_langs.add('python')
        elif ext in ['.js', '.jsx', '.mjs', '.cjs']:
            self.detected_langs.add('javascript')
        elif ext in ['.ts', '.tsx']:
            self.detected_langs.add('typescript') 
            self.detected_langs.add('javascript')
        elif ext == '.vue':
            self.detected_langs.add('javascript')
            self.detected_frameworks.add('vue')
        

        
        if filename == 'requirements.txt' and file_path not in self._checked_dep_files:
            self._parse_requirements_txt(file_path)
            self._checked_dep_files.add(file_path)
        elif filename == 'pyproject.toml' and file_path not in self._checked_dep_files:
            self._parse_pyproject_toml(file_path)
            self._checked_dep_files.add(file_path)
        elif filename == 'package.json' and file_path not in self._checked_dep_files:
            self._parse_package_json(file_path)
            self._checked_dep_files.add(file_path)

        
        if filename == 'manage.py':
            self.detected_frameworks.add('django')
        elif filename == 'angular.json':
            self.detected_frameworks.add('angular')
        elif filename == 'vue.config.js':
             self.detected_frameworks.add('vue')
        elif filename == 'next.config.js':
             self.detected_frameworks.add('nextjs')

    def _parse_requirements_txt(self, file_path: str):
        logger.debug(f"Parsing {file_path}")
        try:
            with open(file_path, 'r', encoding='utf-8') as f:
                for line in f:
                    line = line.strip()
                    if not line or line.startswith('#'):
                        continue
                    
                    match = re.match(r'^([a-zA-Z0-9_\-\.]+).*?', line)
                    if match:
                        dep_name = match.group(1).lower()
                        if dep_name in PYTHON_DEP_TO_FRAMEWORK:
                            framework = PYTHON_DEP_TO_FRAMEWORK[dep_name]
                            logger.info(f"Detected framework '{framework}' from dependency '{dep_name}' in {file_path}")
                            self.detected_frameworks.add(framework)
        except Exception as e:
            logger.warning(f"Failed to parse {file_path}: {e}")

    def _parse_pyproject_toml(self, file_path: str):
        if not toml:
            logger.warning("'toml' library not installed. Skipping pyproject.toml parsing.")
            return
        logger.debug(f"Parsing {file_path}")
        try:
            data = toml.load(file_path)
            
            dependencies = data.get('tool', {}).get('poetry', {}).get('dependencies', {})
            dev_dependencies = data.get('tool', {}).get('poetry', {}).get('dev-dependencies', {})
            project_dependencies = data.get('project', {}).get('dependencies', [])
            project_optional_dependencies = data.get('project', {}).get('optional-dependencies', {})

            all_deps: List[str] = list(dependencies.keys()) + list(dev_dependencies.keys()) + project_dependencies
            for group_deps in project_optional_dependencies.values():
                all_deps.extend(group_deps)

            for dep_str in all_deps:
                
                match = re.match(r'^([a-zA-Z0-9_\-\.]+).*?', dep_str)
                if match:
                    dep_name = match.group(1).lower()
                    if dep_name in PYTHON_DEP_TO_FRAMEWORK:
                        framework = PYTHON_DEP_TO_FRAMEWORK[dep_name]
                        logger.info(f"Detected framework '{framework}' from dependency '{dep_name}' in {file_path}")
                        self.detected_frameworks.add(framework)

        except Exception as e:
            logger.warning(f"Failed to parse {file_path}: {e}")

    def _parse_package_json(self, file_path: str):
        logger.debug(f"Parsing {file_path}")
        try:
            with open(file_path, 'r', encoding='utf-8') as f:
                data = json.load(f)
            
            all_deps = {}
            all_deps.update(data.get('dependencies', {}))
            all_deps.update(data.get('devDependencies', {}))

            for dep_name in all_deps.keys():
                dep_name_lower = dep_name.lower()
                if dep_name_lower in JS_DEP_TO_FRAMEWORK:
                    framework = JS_DEP_TO_FRAMEWORK[dep_name_lower]
                    logger.info(f"Detected framework '{framework}' from dependency '{dep_name}' in {file_path}")
                    self.detected_frameworks.add(framework)
                    
                    if framework == 'nextjs':
                         self.detected_frameworks.add('react')

        except Exception as e:
            logger.warning(f"Failed to parse {file_path}: {e}")



if __name__ == '__main__':
    logging.basicConfig(level=logging.INFO)
    detector = TechDetector()
    
    test_dir = "temp_tech_detect_test"
    os.makedirs(os.path.join(test_dir, "subdir"), exist_ok=True)
    with open(os.path.join(test_dir, "main.py"), "w") as f: f.write("import flask\nprint('hello')")
    with open(os.path.join(test_dir, "requirements.txt"), "w") as f: f.write("Flask>=1.0\nrequests")
    with open(os.path.join(test_dir, "package.json"), "w") as f: f.write('{"dependencies": {"react": "^18.0.0"}}')
    with open(os.path.join(test_dir, "subdir", "component.jsx"), "w") as f: f.write("import React from 'react';")
    
    detected_tech = detector.detect(test_dir)
    print(f"\nDetected Tech: {detected_tech}")
    
    
    import shutil
    shutil.rmtree(test_dir) 