"""
ComplianceAuditor — Security Compliance Auditing Framework

A multi-framework compliance auditing tool covering:
  - NIST 800-53 Rev 5
  - CIS Benchmarks for Linux
  - PCI-DSS 4.0
  - HIPAA Security Rule

Author: Edward Marez
License: MIT
Course Coverage: ACC CSIS-3313 Risk Management and Compliance,
                 CSIS-4323 IT Security Auditing
"""

__version__ = "1.0.0"
__author__ = "Edward Marez"
__license__ = "MIT"

from .frameworks import (
    NIST80053Framework,
    CISLinuxFramework,
    PCIDSSFramework,
    HIPAAFramework,
    FRAMEWORK_REGISTRY,
)
from .auditors import SystemAuditor
from .risk import RiskEngine, RiskMatrix, GapAnalyzer
from .reporting import ReportGenerator, ScorecardGenerator
from .audit_trail import AuditTrail

__all__ = [
    "NIST80053Framework",
    "CISLinuxFramework",
    "PCIDSSFramework",
    "HIPAAFramework",
    "FRAMEWORK_REGISTRY",
    "SystemAuditor",
    "RiskEngine",
    "RiskMatrix",
    "GapAnalyzer",
    "ReportGenerator",
    "ScorecardGenerator",
    "AuditTrail",
]
