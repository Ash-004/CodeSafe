# Use an official Python runtime as a parent image
# Choose a version compatible with your dependencies
FROM python:3.11-slim

# Set the working directory in the container
WORKDIR /app

# Install system dependencies
# - git: needed for cloning tree-sitter grammars
# - graphviz/libgraphviz-dev: might be needed if using pygraphviz for visualization
# - build-essential: for compiling tree-sitter grammars and Python packages with C extensions
RUN apt-get update && apt-get install -y --no-install-recommends \
    git \
    graphviz \
    libgraphviz-dev \
    build-essential \
    # Add any other system deps needed by your analysis tool or project \
    && rm -rf /var/lib/apt/lists/*

# Copy the requirements file for the *analyzer* itself
COPY requirements.txt .

# Install Python dependencies for the analyzer
# Use --no-cache-dir to reduce image size
# TODO: Add your RAG-specific libraries to requirements.txt
# For example: langchain, faiss-cpu, sentence-transformers, pypdf
RUN pip install --no-cache-dir -r requirements.txt \
    && pip install --no-cache-dir semgrep

# Copy all application code and necessary files from the build context.
# Ensure your .dockerignore file is set up to exclude unnecessary files/directories
# (e.g., .git, .vscode, __pycache__, local venv).
COPY . .
# This will copy backend/, temp_analyze_django.py, vulnerable-django-app/, plan.md, etc.

# Setup for tree-sitter
# ASTGenerator (in backend/parser/ast_generator.py) expects to run:
# Language.build_library('build/languages.so', ['vendor/tree-sitter-python', ...])
# These paths are relative to the CWD when ASTGenerator is initialized.
# Assuming CWD will be /app (from WORKDIR and CMD execution of temp_analyze_django.py).
RUN mkdir -p /app/vendor /app/build
RUN git clone --depth 1 https://github.com/tree-sitter/tree-sitter-python /app/vendor/tree-sitter-python
RUN git clone --depth 1 https://github.com/tree-sitter/tree-sitter-javascript /app/vendor/tree-sitter-javascript
# The ASTGenerator's __init__ method will compile the .so file at runtime on its first use.

# Mark the directory as safe for git commands (might be needed by ASTGenerator or other tools)
RUN git config --global --add safe.directory /app

# Create output directory for graph files (as in original Dockerfile)
RUN mkdir -p /app/output

# Create a non-root user and set up permissions
# The appuser needs to own directories it might write to, e.g., /app/build (for languages.so) and /app/output.
# /app/vendor is chowned as a good measure, though typically read-only after clone.
RUN useradd --create-home --shell /bin/bash appuser \
    && chown -R appuser:appuser /app/vendor \
    && chown -R appuser:appuser /app/build \
    && chown -R appuser:appuser /app/output

# Switch to the non-root user
USER appuser

# Create volume mount point (as in original Dockerfile)
VOLUME /app/output

# Define the command to run the analysis scripts in sequence
# This will execute when the container starts
CMD ["sh", "-c", "python augment_jarvis_graph.py && python enrich_jarvis_graph_with_semgrep.py"]

# Default command (optional, can be overridden)
# CMD ["--help"]

# The broad "COPY . ." above replaces the need for these specific copies if the Dockerfile
# is at the project root and the build context is '.':
# COPY backend backend
# COPY temp_analyze_django.py .
# COPY vulnerable-django-app vulnerable-django-app 