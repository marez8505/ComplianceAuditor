"""
Base compliance framework definition.

Provides the abstract base class that all framework implementations must inherit.
Each framework defines its controls and how to check them against a live system.
"""

import abc
import json
import os
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any, Dict, List, Optional


class CheckStatus(str, Enum):
    """Result status for an individual compliance check."""
    PASS = "PASS"
    FAIL = "FAIL"
    NOT_APPLICABLE = "NOT_APPLICABLE"
    ERROR = "ERROR"
    MANUAL = "MANUAL"


class RiskLevel(str, Enum):
    """Risk severity levels mapped to numeric scores."""
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"

    @staticmethod
    def from_score(score: int) -> "RiskLevel":
        if score >= 20:
            return RiskLevel.CRITICAL
        elif score >= 15:
            return RiskLevel.HIGH
        elif score >= 10:
            return RiskLevel.MEDIUM
        elif score >= 5:
            return RiskLevel.LOW
        else:
            return RiskLevel.INFO


@dataclass
class CheckResult:
    """Result of a single compliance control check."""
    control_id: str
    control_name: str
    framework: str
    status: CheckStatus
    description: str
    details: str = ""
    remediation: List[str] = field(default_factory=list)
    likelihood: int = 1
    impact: int = 1
    timestamp: str = field(default_factory=lambda: datetime.utcnow().isoformat() + "Z")
    evidence: Dict[str, Any] = field(default_factory=dict)
    references: List[str] = field(default_factory=list)

    @property
    def risk_score(self) -> int:
        if self.status == CheckStatus.PASS:
            return 0
        return self.likelihood * self.impact

    @property
    def risk_level(self) -> RiskLevel:
        return RiskLevel.from_score(self.risk_score)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "control_id": self.control_id,
            "control_name": self.control_name,
            "framework": self.framework,
            "status": self.status.value,
            "description": self.description,
            "details": self.details,
            "remediation": self.remediation,
            "likelihood": self.likelihood,
            "impact": self.impact,
            "risk_score": self.risk_score,
            "risk_level": self.risk_level.value,
            "timestamp": self.timestamp,
            "evidence": self.evidence,
            "references": self.references,
        }


@dataclass
class AuditResult:
    """Aggregated audit result for a complete framework run."""
    framework_id: str
    framework_name: str
    framework_version: str
    baseline: str
    start_time: str
    end_time: str = ""
    checks: List[CheckResult] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)

    @property
    def total_checks(self) -> int:
        return len(self.checks)

    @property
    def passed(self) -> int:
        return sum(1 for c in self.checks if c.status == CheckStatus.PASS)

    @property
    def failed(self) -> int:
        return sum(1 for c in self.checks if c.status == CheckStatus.FAIL)

    @property
    def not_applicable(self) -> int:
        return sum(1 for c in self.checks if c.status == CheckStatus.NOT_APPLICABLE)

    @property
    def errors(self) -> int:
        return sum(1 for c in self.checks if c.status == CheckStatus.ERROR)

    @property
    def manual(self) -> int:
        return sum(1 for c in self.checks if c.status == CheckStatus.MANUAL)

    @property
    def compliance_percentage(self) -> float:
        evaluated = self.passed + self.failed
        if evaluated == 0:
            return 0.0
        return round((self.passed / evaluated) * 100, 1)

    @property
    def aggregate_risk_score(self) -> int:
        return sum(c.risk_score for c in self.checks if c.status == CheckStatus.FAIL)

    @property
    def top_findings(self) -> List[CheckResult]:
        """Returns the top 5 highest-risk failed checks."""
        failed = [c for c in self.checks if c.status == CheckStatus.FAIL]
        return sorted(failed, key=lambda c: c.risk_score, reverse=True)[:5]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "framework_id": self.framework_id,
            "framework_name": self.framework_name,
            "framework_version": self.framework_version,
            "baseline": self.baseline,
            "start_time": self.start_time,
            "end_time": self.end_time,
            "summary": {
                "total_checks": self.total_checks,
                "passed": self.passed,
                "failed": self.failed,
                "not_applicable": self.not_applicable,
                "errors": self.errors,
                "manual": self.manual,
                "compliance_percentage": self.compliance_percentage,
                "aggregate_risk_score": self.aggregate_risk_score,
            },
            "checks": [c.to_dict() for c in self.checks],
            "metadata": self.metadata,
        }


class BaseFramework(abc.ABC):
    """
    Abstract base class for all compliance frameworks.

    Subclasses implement:
      - load_controls(): Load framework control definitions.
      - run_audit(): Execute all checks and return AuditResult.
      - get_framework_info(): Return framework metadata dict.
    """

    CONTROLS_DIR = os.path.join(os.path.dirname(os.path.dirname(__file__)), "controls")

    def __init__(self, baseline: str = "Moderate"):
        self.baseline = baseline
        self.controls: List[Dict[str, Any]] = []
        self.load_controls()

    @abc.abstractmethod
    def load_controls(self) -> None:
        """Load control/check definitions from JSON source."""
        ...

    @abc.abstractmethod
    def run_audit(self, auditor=None) -> AuditResult:
        """
        Execute all compliance checks.

        Args:
            auditor: Optional pre-initialized system auditor instance.

        Returns:
            AuditResult with all check results.
        """
        ...

    @abc.abstractmethod
    def get_framework_info(self) -> Dict[str, Any]:
        """Return framework metadata (name, version, description, etc.)."""
        ...

    def _load_json(self, filename: str) -> Dict[str, Any]:
        """Load a JSON control definition file from the controls directory."""
        path = os.path.join(self.CONTROLS_DIR, filename)
        with open(path, "r") as f:
            return json.load(f)

    def _make_result(
        self,
        control: Dict[str, Any],
        status: CheckStatus,
        details: str,
        evidence: Optional[Dict[str, Any]] = None,
    ) -> CheckResult:
        """Helper to create a CheckResult from a control definition dict."""
        control_id = control.get("id", "UNKNOWN")
        name = control.get("name") or control.get("title", "Unknown Control")
        description = control.get("description", "")
        remediation = control.get("remediation", [])
        likelihood = control.get("likelihood", 1)
        impact = control.get("impact", 1)
        references = control.get("references", [])

        return CheckResult(
            control_id=control_id,
            control_name=name,
            framework=self.get_framework_info()["id"],
            status=status,
            description=description,
            details=details,
            remediation=remediation if isinstance(remediation, list) else [remediation],
            likelihood=likelihood,
            impact=impact,
            evidence=evidence or {},
            references=references,
        )

    def get_control_by_id(self, control_id: str) -> Optional[Dict[str, Any]]:
        """Look up a control definition by its ID."""
        for control in self.controls:
            if control.get("id") == control_id:
                return control
        return None

    def __repr__(self) -> str:
        info = self.get_framework_info()
        return f"<{info['name']} v{info['version']} ({len(self.controls)} controls)>"
