from setuptools import setup, find_packages

setup(
    name="codesafe",
    version="1.0.0",
    packages=find_packages(),
    install_requires=[
        "networkx",
    ],
    entry_points={
        'console_scripts': [
            'run-semgrep-enricher=semgrep_enricher.run_semgrep_enricher:main',
        ],
    },
) 