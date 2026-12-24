import unittest
from types import SimpleNamespace

from complianceauditor.reporting.report_generator import ReportGenerator


class FallbackReportSecurityTests(unittest.TestCase):
    def test_fallback_reports_escape_untrusted_fields_and_disable_scripts(self):
        payload = "<script>alert(1)</script>"
        check = SimpleNamespace(
            status=SimpleNamespace(value=payload),
            control_id=payload,
            control_name=payload,
            details=payload,
            risk_score=payload,
            remediation=[payload],
        )
        result = SimpleNamespace(
            checks=[check],
            framework_name=payload,
            framework_version=payload,
            passed=1,
            failed=1,
            not_applicable=0,
            manual=0,
            compliance_percentage=50,
            total_checks=2,
            aggregate_risk_score=5,
        )
        finding = SimpleNamespace(
            framework=payload,
            control_id=payload,
            control_name=payload,
            risk_level=payload,
            risk_score=payload,
            remediation=[payload],
        )
        risk = SimpleNamespace(
            overall_risk_level=payload,
            aggregate_score=payload,
            critical=[finding],
            high=[],
            medium=[],
            low=[],
        )
        generator = ReportGenerator()

        full_report = generator._fallback_full_html([result], risk)
        executive_report = generator._fallback_executive_html([result], risk)

        for report in (full_report, executive_report):
            self.assertNotIn(payload, report)
            self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", report)
            self.assertIn("script-src 'none'", report)


if __name__ == "__main__":
    unittest.main()
