"""
ComplianceAuditor - Compliance framework modules.

Available frameworks:
  - NIST 800-53 Rev 5
  - CIS Benchmarks for Linux
  - PCI-DSS 4.0
  - HIPAA Security Rule
"""

from .nist_800_53 import NIST80053Framework
from .cis_linux import CISLinuxFramework
from .pci_dss import PCIDSSFramework
from .hipaa import HIPAAFramework

FRAMEWORK_REGISTRY = {
    "nist": NIST80053Framework,
    "cis-linux": CISLinuxFramework,
    "pci": PCIDSSFramework,
    "hipaa": HIPAAFramework,
}

__all__ = [
    "NIST80053Framework",
    "CISLinuxFramework",
    "PCIDSSFramework",
    "HIPAAFramework",
    "FRAMEWORK_REGISTRY",
]
