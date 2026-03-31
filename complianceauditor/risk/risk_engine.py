"""
Risk assessment engine.

Implements a Likelihood × Impact risk scoring model:
  Score = Likelihood (1-5) × Impact (1-5) = 1-25
  
Risk levels:
  Critical: 20-25 (immediate action required)
  High:     15-19 (address within 30 days)
  Medium:   10-14 (address within 90 days)
  Low:       5-9  (address in next planning cycle)
  Info:      1-4  (informational / monitoring)
"""

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from ..frameworks.base_framework import AuditResult, CheckResult, CheckStatus, RiskLevel


@dataclass
class RiskFinding:
    """A prioritized risk finding from an audit."""
    control_id: str
    control_name: str
    framework: str
    likelihood: int
    impact: int
    risk_score: int
    risk_level: str
    description: str
    details: str
    remediation: List[str]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "control_id": self.control_id,
            "control_name": self.control_name,
            "framework": self.framework,
            "likelihood": self.likelihood,
            "impact": self.impact,
            "risk_score": self.risk_score,
            "risk_level": self.risk_level,
            "description": self.description,
            "details": self.details,
            "remediation": self.remediation,
        }


@dataclass
class RiskAssessment:
    """Complete risk assessment for one or more audit results."""
    frameworks: List[str]
    total_findings: int
    critical: List[RiskFinding] = field(default_factory=list)
    high: List[RiskFinding] = field(default_factory=list)
    medium: List[RiskFinding] = field(default_factory=list)
    low: List[RiskFinding] = field(default_factory=list)
    info: List[RiskFinding] = field(default_factory=list)
    aggregate_score: int = 0
    per_framework: Dict[str, Dict[str, Any]] = field(default_factory=dict)

    @property
    def overall_risk_level(self) -> str:
        if self.critical:
            return "CRITICAL"
        if self.high:
            return "HIGH"
        if self.medium:
            return "MEDIUM"
        if self.low:
            return "LOW"
        return "INFO"

    @property
    def critical_count(self) -> int:
        return len(self.critical)

    @property
    def high_count(self) -> int:
        return len(self.high)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "frameworks": self.frameworks,
            "total_findings": self.total_findings,
            "overall_risk_level": self.overall_risk_level,
            "aggregate_score": self.aggregate_score,
            "counts": {
                "critical": len(self.critical),
                "high": len(self.high),
                "medium": len(self.medium),
                "low": len(self.low),
                "info": len(self.info),
            },
            "critical": [f.to_dict() for f in self.critical],
            "high": [f.to_dict() for f in self.high],
            "medium": [f.to_dict() for f in self.medium],
            "low": [f.to_dict() for f in self.low],
            "info": [f.to_dict() for f in self.info],
            "per_framework": self.per_framework,
        }


class RiskEngine:
    """
    Calculates risk scores from audit results.

    Risk model:
      - Likelihood (1-5): How likely is this vulnerability to be exploited?
        1=Rare, 2=Unlikely, 3=Possible, 4=Likely, 5=Almost Certain
      - Impact (1-5): What is the business impact if exploited?
        1=Negligible, 2=Minor, 3=Moderate, 4=Major, 5=Catastrophic
      - Risk Score = Likelihood × Impact (1-25)
    """

    LIKELIHOOD_LABELS = {1: "Rare", 2: "Unlikely", 3: "Possible", 4: "Likely", 5: "Almost Certain"}
    IMPACT_LABELS = {1: "Negligible", 2: "Minor", 3: "Moderate", 4: "Major", 5: "Catastrophic"}

    def assess(self, audit_results: List[AuditResult]) -> RiskAssessment:
        """
        Build a risk assessment from one or more AuditResult objects.
        
        Args:
            audit_results: List of audit results to assess.
            
        Returns:
            RiskAssessment with all findings prioritized by risk score.
        """
        frameworks = [r.framework_id for r in audit_results]
        all_findings: List[RiskFinding] = []
        per_framework: Dict[str, Dict[str, Any]] = {}

        for audit_result in audit_results:
            fw_findings = []
            fw_score = 0

            for check in audit_result.checks:
                if check.status != CheckStatus.FAIL:
                    continue

                score = check.risk_score
                level = RiskLevel.from_score(score).value
                fw_score += score

                finding = RiskFinding(
                    control_id=check.control_id,
                    control_name=check.control_name,
                    framework=check.framework,
                    likelihood=check.likelihood,
                    impact=check.impact,
                    risk_score=score,
                    risk_level=level,
                    description=check.description,
                    details=check.details,
                    remediation=check.remediation,
                )
                fw_findings.append(finding)
                all_findings.append(finding)

            per_framework[audit_result.framework_id] = {
                "framework_name": audit_result.framework_name,
                "compliance_percentage": audit_result.compliance_percentage,
                "total_checks": audit_result.total_checks,
                "passed": audit_result.passed,
                "failed": audit_result.failed,
                "aggregate_risk_score": fw_score,
                "findings_count": len(fw_findings),
                "critical": sum(1 for f in fw_findings if f.risk_level == "CRITICAL"),
                "high": sum(1 for f in fw_findings if f.risk_level == "HIGH"),
                "medium": sum(1 for f in fw_findings if f.risk_level == "MEDIUM"),
                "low": sum(1 for f in fw_findings if f.risk_level == "LOW"),
            }

        # Sort all findings by risk score descending
        all_findings.sort(key=lambda f: f.risk_score, reverse=True)

        # Bucket by risk level
        critical = [f for f in all_findings if f.risk_level == "CRITICAL"]
        high = [f for f in all_findings if f.risk_level == "HIGH"]
        medium = [f for f in all_findings if f.risk_level == "MEDIUM"]
        low = [f for f in all_findings if f.risk_level == "LOW"]
        info = [f for f in all_findings if f.risk_level == "INFO"]
        aggregate = sum(f.risk_score for f in all_findings)

        return RiskAssessment(
            frameworks=frameworks,
            total_findings=len(all_findings),
            critical=critical,
            high=high,
            medium=medium,
            low=low,
            info=info,
            aggregate_score=aggregate,
            per_framework=per_framework,
        )

    def score_to_label(self, likelihood: int, impact: int) -> str:
        """Return a human-readable risk label."""
        score = likelihood * impact
        level = RiskLevel.from_score(score)
        return f"{level.value} (L={self.LIKELIHOOD_LABELS.get(likelihood, likelihood)}, " \
               f"I={self.IMPACT_LABELS.get(impact, impact)}, Score={score})"
