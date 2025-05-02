from setuptools import setup, find_packages

setup(
    name='securecode',
    version='0.1.0',
    packages=find_packages(include=['backend*', 'frontend*']), 
    install_requires=[
    ],
    entry_points={
        'console_scripts': [
            'securecode=frontend.cli.main:cli', 
        ],
    },
) 