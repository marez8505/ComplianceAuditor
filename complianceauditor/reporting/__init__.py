"""
ComplianceAuditor — Reporting modules.

Generates HTML and JSON audit reports, compliance scorecards,
and executive summaries.
"""

from .report_generator import ReportGenerator
from .scorecard import ScorecardGenerator

__all__ = ["ReportGenerator", "ScorecardGenerator"]
