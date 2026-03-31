"""
ComplianceAuditor — Security Compliance Auditing Framework
Author: Edward Marez
License: MIT
"""

from setuptools import setup, find_packages
import os

HERE = os.path.abspath(os.path.dirname(__file__))

with open(os.path.join(HERE, "README.md"), encoding="utf-8") as f:
    long_description = f.read()

setup(
    name="complianceauditor",
    version="1.0.0",
    author="Edward Marez",
    author_email="edward.marez@example.com",
    description=(
        "A multi-framework security compliance auditing tool covering "
        "NIST 800-53, CIS Linux Benchmarks, PCI-DSS 4.0, and HIPAA Security Rule."
    ),
    long_description=long_description,
    long_description_content_type="text/markdown",
    url="https://github.com/edwardmarez/complianceauditor",
    packages=find_packages(exclude=["tests*"]),
    package_data={
        "complianceauditor": [
            "controls/*.json",
            "reporting/templates/*.html",
        ],
    },
    install_requires=[
        "pyyaml>=6.0",
        "jinja2>=3.1.0",
    ],
    extras_require={
        "dev": ["pytest", "pytest-cov"],
    },
    python_requires=">=3.8",
    entry_points={
        "console_scripts": [
            "complianceauditor=complianceauditor.main:main",
        ],
    },
    classifiers=[
        "Development Status :: 4 - Beta",
        "Environment :: Console",
        "Intended Audience :: Information Technology",
        "Intended Audience :: System Administrators",
        "License :: OSI Approved :: MIT License",
        "Operating System :: POSIX :: Linux",
        "Programming Language :: Python :: 3",
        "Programming Language :: Python :: 3.8",
        "Programming Language :: Python :: 3.9",
        "Programming Language :: Python :: 3.10",
        "Programming Language :: Python :: 3.11",
        "Topic :: Security",
        "Topic :: System :: Systems Administration",
    ],
    keywords=[
        "compliance", "security", "audit", "NIST", "CIS", "PCI-DSS",
        "HIPAA", "risk-management", "information-security",
    ],
    project_urls={
        "Bug Reports": "https://github.com/edwardmarez/complianceauditor/issues",
        "Source": "https://github.com/edwardmarez/complianceauditor",
    },
)
