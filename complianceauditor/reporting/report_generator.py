"""
Report generator.

Produces HTML and JSON audit reports using Jinja2 templates
(with graceful fallback to pure Python if Jinja2 unavailable).
"""

import json
import os
from datetime import datetime
from html import escape
from typing import Any, Dict, List, Optional

from ..frameworks.base_framework import AuditResult, CheckStatus
from ..risk.risk_engine import RiskAssessment


TEMPLATES_DIR = os.path.join(os.path.dirname(__file__), "templates")


def _escape_html(value: Any) -> str:
    """Escape untrusted report data before inserting it into fallback HTML."""
    return escape(str(value), quote=True)


class ReportGenerator:
    """
    Generates audit reports in multiple formats.

    Supported formats: html, json
    Supported types: full (detailed findings), executive (summary)
    """

    def generate(
        self,
        audit_results: List[AuditResult],
        risk_assessment: Optional[RiskAssessment],
        output_path: str,
        fmt: str = "html",
        report_type: str = "full",
    ) -> str:
        """
        Generate and save a report.

        Args:
            audit_results: List of completed audit results.
            risk_assessment: Optional pre-computed risk assessment.
            output_path: File path to write the report.
            fmt: 'html' or 'json'
            report_type: 'full' or 'executive'

        Returns:
            Path to the written report file.
        """
        if fmt == "json":
            return self._generate_json(audit_results, risk_assessment, output_path)
        elif fmt == "html":
            if report_type == "executive":
                return self._generate_executive_html(audit_results, risk_assessment, output_path)
            else:
                return self._generate_full_html(audit_results, risk_assessment, output_path)
        else:
            raise ValueError(f"Unsupported format: {fmt}. Use 'html' or 'json'.")

    # ------------------------------------------------------------------ #
    # JSON report                                                          #
    # ------------------------------------------------------------------ #

    def _generate_json(
        self,
        audit_results: List[AuditResult],
        risk_assessment: Optional[RiskAssessment],
        output_path: str,
    ) -> str:
        report = {
            "generated_at": datetime.utcnow().isoformat() + "Z",
            "generator": "ComplianceAuditor",
            "version": "1.0.0",
            "audit_results": [r.to_dict() for r in audit_results],
            "risk_assessment": risk_assessment.to_dict() if risk_assessment else None,
        }
        with open(output_path, "w") as f:
            json.dump(report, f, indent=2)
        return output_path

    # ------------------------------------------------------------------ #
    # HTML reports                                                         #
    # ------------------------------------------------------------------ #

    def _generate_full_html(
        self,
        audit_results: List[AuditResult],
        risk_assessment: Optional[RiskAssessment],
        output_path: str,
    ) -> str:
        template_path = os.path.join(TEMPLATES_DIR, "audit_report.html")
        try:
            from jinja2 import Environment, FileSystemLoader
            env = Environment(
                loader=FileSystemLoader(TEMPLATES_DIR),
                autoescape=True,
            )
            template = env.get_template("audit_report.html")
            html = template.render(
                audit_results=audit_results,
                risk_assessment=risk_assessment,
                generated_at=datetime.utcnow().strftime("%Y-%m-%d %H:%M UTC"),
                CheckStatus=CheckStatus,
            )
        except ImportError:
            html = self._fallback_full_html(audit_results, risk_assessment)

        with open(output_path, "w") as f:
            f.write(html)
        return output_path

    def _generate_executive_html(
        self,
        audit_results: List[AuditResult],
        risk_assessment: Optional[RiskAssessment],
        output_path: str,
    ) -> str:
        try:
            from jinja2 import Environment, FileSystemLoader
            env = Environment(
                loader=FileSystemLoader(TEMPLATES_DIR),
                autoescape=True,
            )
            template = env.get_template("executive_summary.html")
            html = template.render(
                audit_results=audit_results,
                risk_assessment=risk_assessment,
                generated_at=datetime.utcnow().strftime("%Y-%m-%d %H:%M UTC"),
                CheckStatus=CheckStatus,
            )
        except ImportError:
            html = self._fallback_executive_html(audit_results, risk_assessment)

        with open(output_path, "w") as f:
            f.write(html)
        return output_path

    # ------------------------------------------------------------------ #
    # Fallback HTML (no Jinja2)                                           #
    # ------------------------------------------------------------------ #

    def _fallback_full_html(self, audit_results, risk_assessment) -> str:
        """Pure Python fallback HTML generator."""
        sections = []
        for r in audit_results:
            checks_html = ""
            for c in r.checks:
                status = c.status.value
                color = {"PASS": "green", "FAIL": "red", "ERROR": "orange",
                         "MANUAL": "blue", "NOT_APPLICABLE": "gray"}.get(status, "black")
                rem = "".join(f"<li>{_escape_html(step)}</li>" for step in c.remediation)
                checks_html += f"""
                <tr>
                  <td><strong>{_escape_html(c.control_id)}</strong></td>
                  <td>{_escape_html(c.control_name)}</td>
                  <td style="color:{color}"><strong>{_escape_html(status)}</strong></td>
                  <td>{_escape_html(c.details[:200])}</td>
                  <td>{_escape_html(c.risk_score)}</td>
                  <td><ul>{rem}</ul></td>
                </tr>"""

            sections.append(f"""
            <section>
              <h2>{_escape_html(r.framework_name)} v{_escape_html(r.framework_version)}</h2>
              <div class="scorecard">
                <span class="stat">Passed: <strong style="color:green">{_escape_html(r.passed)}</strong></span>
                <span class="stat">Failed: <strong style="color:red">{_escape_html(r.failed)}</strong></span>
                <span class="stat">N/A: {_escape_html(r.not_applicable)}</span>
                <span class="stat">Manual: {_escape_html(r.manual)}</span>
                <span class="stat">Compliance: <strong>{_escape_html(r.compliance_percentage)}%</strong></span>
              </div>
              <table border="1" cellpadding="6" cellspacing="0" width="100%">
                <thead><tr>
                  <th>Control ID</th><th>Name</th><th>Status</th>
                  <th>Details</th><th>Risk Score</th><th>Remediation</th>
                </tr></thead>
                <tbody>{checks_html}</tbody>
              </table>
            </section>""")

        risk_html = ""
        if risk_assessment:
            risk_html = f"""
            <section>
              <h2>Risk Assessment Summary</h2>
              <p>Overall Risk Level: <strong>{_escape_html(risk_assessment.overall_risk_level)}</strong></p>
              <p>Aggregate Risk Score: {_escape_html(risk_assessment.aggregate_score)}</p>
              <p>Critical: {len(risk_assessment.critical)} |
                 High: {len(risk_assessment.high)} |
                 Medium: {len(risk_assessment.medium)} |
                 Low: {len(risk_assessment.low)}</p>
            </section>"""

        return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'none'; img-src data:">
  <title>ComplianceAuditor — Full Audit Report</title>
  <style>
    body {{ font-family: Arial, sans-serif; margin: 20px; color: #333; }}
    h1 {{ color: #1a3c5e; }}
    h2 {{ color: #2c5282; border-bottom: 2px solid #2c5282; padding-bottom: 5px; }}
    .scorecard {{ background: #f0f4f8; padding: 10px; margin: 10px 0; border-radius: 5px; }}
    .stat {{ margin-right: 20px; }}
    table {{ border-collapse: collapse; font-size: 13px; }}
    th {{ background: #2c5282; color: white; }}
    tr:nth-child(even) {{ background: #f8f9fa; }}
    footer {{ margin-top: 30px; font-size: 11px; color: #666; }}
  </style>
</head>
<body>
  <h1>ComplianceAuditor — Security Compliance Audit Report</h1>
  <p>Generated: {datetime.utcnow().strftime("%Y-%m-%d %H:%M UTC")} | Author: Edward Marez</p>
  {risk_html}
  {"".join(sections)}
  <footer>Generated by ComplianceAuditor v1.0.0 | CSIS-3313 / CSIS-4323 | MIT License</footer>
</body>
</html>"""

    def _fallback_executive_html(self, audit_results, risk_assessment) -> str:
        rows = ""
        for r in audit_results:
            pct = r.compliance_percentage
            color = "green" if pct >= 80 else ("orange" if pct >= 60 else "red")
            rows += f"""
            <tr>
              <td>{_escape_html(r.framework_name)}</td>
              <td>{_escape_html(r.total_checks)}</td>
              <td style="color:green">{_escape_html(r.passed)}</td>
              <td style="color:red">{_escape_html(r.failed)}</td>
              <td>{_escape_html(r.not_applicable)}</td>
              <td style="color:{color}"><strong>{_escape_html(pct)}%</strong></td>
              <td>{_escape_html(r.aggregate_risk_score)}</td>
            </tr>"""

        top_findings = ""
        if risk_assessment:
            for f in (risk_assessment.critical + risk_assessment.high)[:10]:
                top_findings += f"""
                <tr>
                  <td>{_escape_html(f.framework)}</td>
                  <td>{_escape_html(f.control_id)}</td>
                  <td>{_escape_html(f.control_name)}</td>
                  <td style="color:red"><strong>{_escape_html(f.risk_level)}</strong></td>
                  <td>{_escape_html(f.risk_score)}</td>
                  <td>{_escape_html(f.remediation[0] if f.remediation else '')}</td>
                </tr>"""

        return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'none'; img-src data:">
  <title>ComplianceAuditor — Executive Summary</title>
  <style>
    body {{ font-family: Arial, sans-serif; margin: 20px; color: #333; }}
    h1 {{ color: #1a3c5e; }}
    h2 {{ color: #2c5282; border-bottom: 2px solid #2c5282; padding-bottom: 5px; }}
    table {{ border-collapse: collapse; width: 100%; font-size: 14px; }}
    th {{ background: #2c5282; color: white; padding: 8px; }}
    td {{ padding: 6px; border: 1px solid #ddd; }}
    tr:nth-child(even) {{ background: #f8f9fa; }}
    .risk-banner {{ padding: 15px; border-radius: 8px; margin: 10px 0; }}
    .critical {{ background: #fee2e2; border-left: 5px solid red; }}
    .high {{ background: #fef3c7; border-left: 5px solid orange; }}
    .medium {{ background: #fefce8; border-left: 5px solid #ca8a04; }}
    .pass {{ background: #dcfce7; border-left: 5px solid green; }}
    footer {{ margin-top: 30px; font-size: 11px; color: #666; }}
  </style>
</head>
<body>
  <h1>ComplianceAuditor — Executive Summary</h1>
  <p>Generated: {datetime.utcnow().strftime("%Y-%m-%d %H:%M UTC")} | Confidential</p>

  {"<div class='risk-banner critical'><strong>⚠ CRITICAL RISK:</strong> Immediate remediation required.</div>" if risk_assessment and risk_assessment.critical else ""}
  {"<div class='risk-banner high'><strong>⚠ HIGH RISK:</strong> Address within 30 days.</div>" if risk_assessment and not risk_assessment.critical and risk_assessment.high else ""}
  {"<div class='risk-banner pass'><strong>✓ COMPLIANCE ACCEPTABLE</strong></div>" if risk_assessment and not risk_assessment.critical and not risk_assessment.high else ""}

  <h2>Compliance Summary</h2>
  <table>
    <thead><tr>
      <th>Framework</th><th>Total</th><th>Passed</th><th>Failed</th>
      <th>N/A</th><th>Compliance %</th><th>Risk Score</th>
    </tr></thead>
    <tbody>{rows}</tbody>
  </table>

  <h2>Top Risk Findings (Critical & High)</h2>
  <table>
    <thead><tr>
      <th>Framework</th><th>Control ID</th><th>Control Name</th>
      <th>Risk Level</th><th>Risk Score</th><th>Primary Remediation</th>
    </tr></thead>
    <tbody>{top_findings if top_findings else "<tr><td colspan='6'>No critical or high findings.</td></tr>"}</tbody>
  </table>

  <footer>Generated by ComplianceAuditor v1.0.0 | Author: Edward Marez | MIT License</footer>
</body>
</html>"""
