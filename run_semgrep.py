#!/usr/bin/env python3

"""
Main entry point for running the Semgrep enricher workflow.
This script simply imports and calls the run_semgrep_enricher module.
"""

import sys
from semgrep_enricher.run_semgrep_enricher import main

if __name__ == "__main__":
    main() 