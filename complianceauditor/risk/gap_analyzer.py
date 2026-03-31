"""
Gap analysis engine.

Identifies compliance gaps across frameworks and maps control overlaps.
Shows which controls are equivalent across NIST, CIS, PCI-DSS, and HIPAA.
"""

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Set

from ..frameworks.base_framework import AuditResult, CheckStatus


# Cross-framework control mapping
# Format: {description: [(framework_id, control_id), ...]}
CONTROL_CROSSWALK = [
    {
        "theme": "Account Lockout / Failed Login Attempts",
        "controls": [
            ("nist", "AC-7", "Unsuccessful Logon Attempts"),
            ("cis-linux", "CIS-5.3.1", "Password creation requirements (PAM faillock)"),
            ("pci", "PCI-8.3", "User authentication strengthened"),
            ("hipaa", "HIPAA-164.312(d)", "Person or Entity Authentication"),
        ]
    },
    {
        "theme": "SSH Root Login Disabled",
        "controls": [
            ("nist", "AC-17", "Remote Access"),
            ("cis-linux", "CIS-5.2.8", "SSH root login disabled"),
            ("pci", "PCI-2.1", "Vendor default accounts changed"),
            ("hipaa", "HIPAA-164.312(a)(1)", "Access Control - Unique User Identification"),
        ]
    },
    {
        "theme": "Audit Logging / Event Logging",
        "controls": [
            ("nist", "AU-2", "Event Logging"),
            ("nist", "AU-12", "Audit Record Generation"),
            ("cis-linux", "CIS-4.1.1", "auditd installed"),
            ("cis-linux", "CIS-4.2.1", "rsyslog installed"),
            ("pci", "PCI-10.1", "Audit logs implemented"),
            ("hipaa", "HIPAA-164.312(b)", "Audit Controls"),
        ]
    },
    {
        "theme": "Password Policy / Authenticator Management",
        "controls": [
            ("nist", "IA-5", "Authenticator Management"),
            ("cis-linux", "CIS-5.4.1", "Password expiration ≤365 days"),
            ("cis-linux", "CIS-5.4.2", "Minimum days between changes"),
            ("pci", "PCI-8.3", "User authentication strengthened"),
            ("hipaa", "HIPAA-164.312(d)", "Person or Entity Authentication"),
        ]
    },
    {
        "theme": "Least Privilege / Restrict Access",
        "controls": [
            ("nist", "AC-6", "Least Privilege"),
            ("cis-linux", "CIS-6.2.3", "Root is only UID 0 account"),
            ("pci", "PCI-7.1", "Access restricted by need to know"),
            ("hipaa", "HIPAA-164.308(a)(4)", "Information Access Management"),
        ]
    },
    {
        "theme": "Firewall / Boundary Protection",
        "controls": [
            ("nist", "SC-7", "Boundary Protection"),
            ("cis-linux", "CIS-3.1.1", "IP forwarding disabled"),
            ("pci", "PCI-1.2", "Firewall/router configuration"),
            ("hipaa", "HIPAA-164.312(e)(1)", "Transmission Security"),
        ]
    },
    {
        "theme": "Encryption / Transmission Security",
        "controls": [
            ("nist", "SC-8", "Transmission Confidentiality and Integrity"),
            ("nist", "SC-13", "Cryptographic Protection"),
            ("cis-linux", "CIS-5.2.10", "SSH Protocol 2 only"),
            ("pci", "PCI-4.1", "Strong cryptography for transmissions"),
            ("hipaa", "HIPAA-164.312(e)(1)", "Transmission Security"),
            ("hipaa", "HIPAA-164.312(e)(2)", "Encryption and Decryption"),
        ]
    },
    {
        "theme": "File Integrity / System Monitoring",
        "controls": [
            ("nist", "SI-4", "System Monitoring"),
            ("nist", "SI-3", "Malicious Code Protection"),
            ("pci", "PCI-5.1", "Anti-malware deployed"),
            ("hipaa", "HIPAA-164.312(c)(1)", "Integrity Controls"),
        ]
    },
    {
        "theme": "Patch Management / Flaw Remediation",
        "controls": [
            ("nist", "SI-2", "Flaw Remediation"),
            ("pci", "PCI-6.3", "Security vulnerabilities addressed"),
            ("pci", "PCI-11.3", "External vulnerabilities addressed"),
            ("hipaa", "HIPAA-164.308(a)(8)", "Evaluation"),
        ]
    },
    {
        "theme": "User Account Management",
        "controls": [
            ("nist", "AC-2", "Account Management"),
            ("cis-linux", "CIS-6.2.2", "No empty passwords"),
            ("cis-linux", "CIS-6.2.3", "Root is only UID 0 account"),
            ("pci", "PCI-8.1", "Unique IDs assigned to users"),
            ("hipaa", "HIPAA-164.308(a)(3)", "Workforce Security"),
        ]
    },
    {
        "theme": "Security Policy Documentation",
        "controls": [
            ("nist", "CM-2", "Baseline Configuration"),
            ("pci", "PCI-12.1", "Security policies documented"),
            ("hipaa", "HIPAA-164.308(a)(1)", "Risk Analysis"),
            ("hipaa", "HIPAA-164.530(j)", "Documentation Retention"),
        ]
    },
]


@dataclass
class GapFinding:
    """A specific compliance gap."""
    control_id: str
    control_name: str
    framework: str
    risk_score: int
    details: str
    remediation: List[str]


@dataclass
class GapAnalysis:
    """Results of cross-framework gap analysis."""
    frameworks_analyzed: List[str]
    total_gaps: int
    gaps_by_framework: Dict[str, List[GapFinding]] = field(default_factory=dict)
    crosswalk_findings: List[Dict[str, Any]] = field(default_factory=list)
    unique_to_framework: Dict[str, List[GapFinding]] = field(default_factory=dict)
    satisfying_multiple: List[Dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "frameworks_analyzed": self.frameworks_analyzed,
            "total_gaps": self.total_gaps,
            "gaps_by_framework": {
                fw: [g.__dict__ for g in gaps]
                for fw, gaps in self.gaps_by_framework.items()
            },
            "crosswalk_findings": self.crosswalk_findings,
            "satisfying_multiple": self.satisfying_multiple,
        }


class GapAnalyzer:
    """
    Identifies compliance gaps and cross-framework control overlaps.
    
    For each failed control, determines which other frameworks have
    equivalent controls (crosswalk), enabling efficient remediation.
    """

    def analyze(self, audit_results: List[AuditResult]) -> GapAnalysis:
        """
        Analyze gaps across multiple framework audit results.
        
        Args:
            audit_results: List of completed AuditResult objects.
            
        Returns:
            GapAnalysis with gaps, crosswalk, and remediation priorities.
        """
        frameworks = [r.framework_id for r in audit_results]
        gaps_by_framework: Dict[str, List[GapFinding]] = {}
        failed_controls: Dict[str, Set[str]] = {}  # framework_id -> set of control IDs

        for result in audit_results:
            fw_id = result.framework_id
            gaps_by_framework[fw_id] = []
            failed_controls[fw_id] = set()

            for check in result.checks:
                if check.status == CheckStatus.FAIL:
                    gap = GapFinding(
                        control_id=check.control_id,
                        control_name=check.control_name,
                        framework=fw_id,
                        risk_score=check.risk_score,
                        details=check.details,
                        remediation=check.remediation,
                    )
                    gaps_by_framework[fw_id].append(gap)
                    failed_controls[fw_id].add(check.control_id)

        # Crosswalk analysis
        crosswalk_findings = []
        satisfying_multiple = []

        for mapping in CONTROL_CROSSWALK:
            theme = mapping["theme"]
            controls = mapping["controls"]

            # Find which frameworks have this theme's controls failing
            failing_frameworks = []
            passing_frameworks = []

            for fw_id, ctrl_id, ctrl_name in controls:
                if fw_id not in failed_controls:
                    continue
                if ctrl_id in failed_controls.get(fw_id, set()):
                    failing_frameworks.append({
                        "framework": fw_id,
                        "control_id": ctrl_id,
                        "control_name": ctrl_name,
                    })
                else:
                    passing_frameworks.append({
                        "framework": fw_id,
                        "control_id": ctrl_id,
                        "control_name": ctrl_name,
                    })

            crosswalk_findings.append({
                "theme": theme,
                "failing": failing_frameworks,
                "passing": passing_frameworks,
                "all_controls": [
                    {"framework": fw, "control_id": cid, "control_name": cname}
                    for fw, cid, cname in controls
                ],
            })

            # If fixing one control satisfies multiple frameworks
            if len(failing_frameworks) > 1:
                satisfying_multiple.append({
                    "theme": theme,
                    "frameworks_affected": [f["framework"] for f in failing_frameworks],
                    "controls": [f["control_id"] for f in failing_frameworks],
                    "remediation_note": (
                        f"Fixing '{theme}' satisfies {len(failing_frameworks)} controls "
                        f"across {len(set(f['framework'] for f in failing_frameworks))} frameworks."
                    ),
                })

        # Sort satisfying_multiple by number of frameworks affected
        satisfying_multiple.sort(key=lambda x: len(x["frameworks_affected"]), reverse=True)

        total_gaps = sum(len(gaps) for gaps in gaps_by_framework.values())

        return GapAnalysis(
            frameworks_analyzed=frameworks,
            total_gaps=total_gaps,
            gaps_by_framework=gaps_by_framework,
            crosswalk_findings=crosswalk_findings,
            unique_to_framework={},
            satisfying_multiple=satisfying_multiple,
        )

    def render_crosswalk_table(self, analysis: GapAnalysis, color: bool = True) -> str:
        """Render a text-based cross-framework control mapping table."""
        _RED = "\033[91m" if color else ""
        _GREEN = "\033[92m" if color else ""
        _BOLD = "\033[1m" if color else ""
        _RESET = "\033[0m" if color else ""
        _YELLOW = "\033[93m" if color else ""

        lines = [f"\n{_BOLD}CROSS-FRAMEWORK CONTROL MAPPING{_RESET}"]
        lines.append("Shows how equivalent controls map across frameworks\n")
        lines.append(f"{'Theme':<35} {'NIST':>8} {'CIS':>8} {'PCI':>8} {'HIPAA':>8}")
        lines.append("─" * 74)

        # Build lookup from crosswalk findings
        for item in analysis.crosswalk_findings:
            theme = item["theme"][:33]
            fw_status: Dict[str, str] = {"nist": "  N/A", "cis-linux": "  N/A",
                                          "pci": "  N/A", "hipaa": "  N/A"}
            for ctrl in item["failing"]:
                fw_status[ctrl["framework"]] = f"{_RED}  FAIL{_RESET}"
            for ctrl in item["passing"]:
                if fw_status[ctrl["framework"]] == "  N/A":
                    fw_status[ctrl["framework"]] = f"{_GREEN}  PASS{_RESET}"

            line = (f"{theme:<35} {fw_status['nist']:>8} {fw_status['cis-linux']:>8} "
                    f"{fw_status['pci']:>8} {fw_status['hipaa']:>8}")
            lines.append(line)

        lines.append("─" * 74)
        if analysis.satisfying_multiple:
            lines.append(f"\n{_BOLD}HIGH-VALUE REMEDIATION TARGETS{_RESET}")
            lines.append("Fixing these issues satisfies multiple frameworks simultaneously:\n")
            for i, item in enumerate(analysis.satisfying_multiple[:5], 1):
                frameworks_str = ", ".join(item["frameworks_affected"])
                lines.append(f"{i}. {_YELLOW}{item['theme']}{_RESET}")
                lines.append(f"   Affects: {frameworks_str}")
                lines.append(f"   {item['remediation_note']}")
                lines.append("")

        return "\n".join(lines)
