"""
Compliance scorecard generator.

Produces a terminal-friendly compliance scorecard for each framework
with pass rates, top findings, and trend indicators.
"""

from typing import Any, Dict, List, Optional

from ..frameworks.base_framework import AuditResult, CheckStatus


_GREEN = "\033[92m"
_RED = "\033[91m"
_ORANGE = "\033[93m"
_YELLOW = "\033[33m"
_BLUE = "\033[94m"
_CYAN = "\033[96m"
_BOLD = "\033[1m"
_RESET = "\033[0m"
_DIM = "\033[2m"


def _pct_color(pct: float, color: bool = True) -> str:
    if not color:
        return f"{pct:.1f}%"
    if pct >= 80:
        return f"{_GREEN}{pct:.1f}%{_RESET}"
    elif pct >= 60:
        return f"{_ORANGE}{pct:.1f}%{_RESET}"
    else:
        return f"{_RED}{pct:.1f}%{_RESET}"


def _bar(pct: float, width: int = 30, color: bool = True) -> str:
    """Render a compliance percentage bar."""
    filled = int((pct / 100) * width)
    empty = width - filled
    bar_chars = "█" * filled + "░" * empty
    if not color:
        return f"[{bar_chars}]"
    if pct >= 80:
        c = _GREEN
    elif pct >= 60:
        c = _ORANGE
    else:
        c = _RED
    return f"[{c}{bar_chars}{_RESET}]"


class ScorecardGenerator:
    """
    Generates compliance scorecards from AuditResult objects.

    Scorecards show:
    - Pass/fail/N/A counts
    - Compliance percentage with visual bar
    - Top 5 highest-risk findings
    - Control family breakdowns (for NIST)
    """

    def generate_scorecard(self, audit_result: AuditResult,
                           previous: Optional[AuditResult] = None,
                           color: bool = True) -> str:
        """Generate a text scorecard for a single framework audit."""
        lines = []
        fw_name = audit_result.framework_name
        pct = audit_result.compliance_percentage
        trend = self._trend(audit_result, previous) if previous else ""

        lines.append(f"\n{'═' * 70}")
        lines.append(f"  {_BOLD}{_CYAN}COMPLIANCE SCORECARD{_RESET}")
        lines.append(f"  Framework:  {_BOLD}{fw_name}{_RESET}")
        lines.append(f"  Baseline:   {audit_result.baseline}")
        lines.append(f"  Host:       {audit_result.metadata.get('host', 'unknown')}")
        lines.append(f"  Audit Time: {audit_result.start_time}")
        lines.append("─" * 70)

        # Summary counts
        t = audit_result.total_checks
        p = audit_result.passed
        f = audit_result.failed
        na = audit_result.not_applicable
        m = audit_result.manual
        e = audit_result.errors

        lines.append(f"  Total Checks:       {t:>4}")
        lines.append(f"  {_GREEN}Passed:{_RESET}             {p:>4}")
        lines.append(f"  {_RED}Failed:{_RESET}             {f:>4}")
        lines.append(f"  {_BLUE}Not Applicable:{_RESET}     {na:>4}")
        lines.append(f"  {_YELLOW}Manual Review:{_RESET}      {m:>4}")
        if e:
            lines.append(f"  {_ORANGE}Errors:{_RESET}             {e:>4}")
        lines.append("")
        lines.append(f"  Compliance: {_bar(pct, color=color)} {_pct_color(pct, color)} {trend}")
        lines.append(f"  Risk Score: {audit_result.aggregate_risk_score}")
        lines.append("─" * 70)

        # Top findings
        top = audit_result.top_findings
        if top:
            lines.append(f"  {_BOLD}TOP {len(top)} RISK FINDINGS:{_RESET}")
            for i, check in enumerate(top, 1):
                lvl = check.risk_level.value
                lvl_color = self._level_color(lvl, color)
                lines.append(
                    f"  {i}. [{lvl_color}] {check.control_id} — {check.control_name}"
                )
                lines.append(f"     Score: {check.risk_score} | {check.details[:80]}")
                if check.remediation:
                    lines.append(f"     Fix:   {check.remediation[0][:80]}")
                lines.append("")
        else:
            lines.append(f"  {_GREEN}No critical findings.{_RESET}")

        lines.append("═" * 70)
        return "\n".join(lines)

    def generate_multi_scorecard(self, audit_results: List[AuditResult],
                                 color: bool = True) -> str:
        """Generate a comparative scorecard across multiple frameworks."""
        lines = []
        lines.append(f"\n{'═' * 70}")
        lines.append(f"  {_BOLD}{_CYAN}MULTI-FRAMEWORK COMPLIANCE SCORECARD{_RESET}")
        lines.append("─" * 70)
        lines.append(f"  {'Framework':<30} {'Pass':>5} {'Fail':>5} {'N/A':>5} {'Score':>8} {'Compliance':>12}")
        lines.append("─" * 70)

        for r in audit_results:
            pct = r.compliance_percentage
            pct_str = _pct_color(pct, color)
            bar = _bar(pct, width=12, color=color)
            lines.append(
                f"  {r.framework_name:<30} {r.passed:>5} {r.failed:>5} "
                f"{r.not_applicable:>5} {r.aggregate_risk_score:>8} {bar} {pct_str}"
            )

        lines.append("═" * 70)
        return "\n".join(lines)

    def _trend(self, current: AuditResult, previous: AuditResult) -> str:
        """Show compliance trend vs previous audit."""
        diff = current.compliance_percentage - previous.compliance_percentage
        if diff > 0:
            return f"{_GREEN}▲ +{diff:.1f}% vs previous audit{_RESET}"
        elif diff < 0:
            return f"{_RED}▼ {diff:.1f}% vs previous audit{_RESET}"
        return f"{_BLUE}→ No change vs previous audit{_RESET}"

    def _level_color(self, level: str, color: bool) -> str:
        if not color:
            return level
        colors = {
            "CRITICAL": f"{_RED}CRITICAL{_RESET}",
            "HIGH": f"{_ORANGE}HIGH    {_RESET}",
            "MEDIUM": f"{_YELLOW}MEDIUM  {_RESET}",
            "LOW": f"{_GREEN}LOW     {_RESET}",
            "INFO": f"{_BLUE}INFO    {_RESET}",
        }
        return colors.get(level, level)
