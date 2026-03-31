"""
Tests for NIST 800-53 Rev 5 framework implementation.

Covers control loading, framework metadata, audit execution,
and result structure validation.
"""

import os
import sys
import unittest

# Add parent directory to path for imports
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from complianceauditor.frameworks.nist_800_53 import NIST80053Framework
from complianceauditor.frameworks.base_framework import (
    AuditResult, CheckResult, CheckStatus, RiskLevel
)
from complianceauditor.auditors.system_auditor import SystemAuditor


class TestNISTFrameworkInit(unittest.TestCase):
    """Test NIST framework initialization and control loading."""

    def setUp(self):
        self.fw = NIST80053Framework(baseline="Moderate")

    def test_framework_loads_controls(self):
        """Framework should load at least 20 NIST controls."""
        self.assertGreater(len(self.fw.controls), 20)

    def test_control_ids_present(self):
        """All expected control families should be represented."""
        control_ids = [c["id"] for c in self.fw.controls]
        expected = ["AC-2", "AC-7", "AU-2", "CM-6", "IA-5", "SC-7", "SI-2"]
        for ctrl_id in expected:
            self.assertIn(ctrl_id, control_ids, f"Control {ctrl_id} missing")

    def test_get_framework_info(self):
        """get_framework_info should return correct metadata."""
        info = self.fw.get_framework_info()
        self.assertEqual(info["id"], "nist")
        self.assertIn("800-53", info["name"])
        self.assertIn("5", info["version"])
        self.assertGreater(info["control_count"], 20)

    def test_baseline_filtering(self):
        """Low baseline should include only Low-applicable controls."""
        fw_low = NIST80053Framework(baseline="Low")
        self.assertEqual(fw_low.baseline, "Low")

    def test_get_control_by_id(self):
        """get_control_by_id should return correct control."""
        ctrl = self.fw.get_control_by_id("AC-7")
        self.assertIsNotNone(ctrl)
        self.assertEqual(ctrl["id"], "AC-7")
        self.assertIn("Unsuccessful", ctrl["name"])

    def test_get_nonexistent_control(self):
        """get_control_by_id should return None for unknown control."""
        ctrl = self.fw.get_control_by_id("XX-999")
        self.assertIsNone(ctrl)

    def test_control_has_required_fields(self):
        """Each control should have required fields."""
        for ctrl in self.fw.controls:
            self.assertIn("id", ctrl, f"Control missing 'id': {ctrl}")
            self.assertIn("name", ctrl, f"Control {ctrl.get('id')} missing 'name'")
            self.assertIn("description", ctrl)
            self.assertIn("likelihood", ctrl)
            self.assertIn("impact", ctrl)
            self.assertGreaterEqual(ctrl["likelihood"], 1)
            self.assertLessEqual(ctrl["likelihood"], 5)
            self.assertGreaterEqual(ctrl["impact"], 1)
            self.assertLessEqual(ctrl["impact"], 5)

    def test_repr(self):
        """__repr__ should return a readable string."""
        r = repr(self.fw)
        self.assertIn("NIST", r)

    def test_families_defined(self):
        """Control families should be defined."""
        self.assertIn("AC", self.fw.families)
        self.assertIn("AU", self.fw.families)
        self.assertIn("SI", self.fw.families)


class TestNISTAuditExecution(unittest.TestCase):
    """Test NIST audit execution against the live system."""

    def setUp(self):
        self.fw = NIST80053Framework(baseline="Moderate")
        self.auditor = SystemAuditor()
        self.auditor.collect()
        self.result = self.fw.run_audit(auditor=self.auditor)

    def test_returns_audit_result(self):
        """run_audit should return an AuditResult instance."""
        self.assertIsInstance(self.result, AuditResult)

    def test_result_has_checks(self):
        """Result should contain check results."""
        self.assertGreater(len(self.result.checks), 0)

    def test_all_checks_are_check_results(self):
        """All check entries should be CheckResult instances."""
        for check in self.result.checks:
            self.assertIsInstance(check, CheckResult)

    def test_check_statuses_are_valid(self):
        """All check statuses should be valid CheckStatus values."""
        valid = set(CheckStatus)
        for check in self.result.checks:
            self.assertIn(check.status, valid)

    def test_risk_scores_are_non_negative(self):
        """Risk scores should be 0 or positive."""
        for check in self.result.checks:
            self.assertGreaterEqual(check.risk_score, 0)
            self.assertLessEqual(check.risk_score, 25)

    def test_compliance_percentage_in_range(self):
        """Compliance percentage should be 0-100."""
        pct = self.result.compliance_percentage
        self.assertGreaterEqual(pct, 0.0)
        self.assertLessEqual(pct, 100.0)

    def test_start_and_end_times_set(self):
        """start_time and end_time should be set after audit."""
        self.assertTrue(self.result.start_time)
        self.assertTrue(self.result.end_time)

    def test_framework_metadata_in_result(self):
        """Result should carry correct framework metadata."""
        self.assertEqual(self.result.framework_id, "nist")
        self.assertIn("NIST", self.result.framework_name)

    def test_to_dict_serializable(self):
        """to_dict should produce JSON-serializable output."""
        import json
        d = self.result.to_dict()
        # Should not raise
        json.dumps(d)

    def test_to_dict_has_summary(self):
        """to_dict should include a summary section."""
        d = self.result.to_dict()
        self.assertIn("summary", d)
        self.assertIn("compliance_percentage", d["summary"])
        self.assertIn("passed", d["summary"])
        self.assertIn("failed", d["summary"])

    def test_top_findings_are_failed(self):
        """top_findings should only return failed checks."""
        for check in self.result.top_findings:
            self.assertEqual(check.status, CheckStatus.FAIL)

    def test_top_findings_sorted_by_risk(self):
        """top_findings should be sorted by risk score descending."""
        top = self.result.top_findings
        for i in range(len(top) - 1):
            self.assertGreaterEqual(top[i].risk_score, top[i + 1].risk_score)

    def test_check_result_to_dict(self):
        """CheckResult.to_dict should include all required keys."""
        if not self.result.checks:
            self.skipTest("No checks to validate")
        check = self.result.checks[0]
        d = check.to_dict()
        required_keys = ["control_id", "control_name", "framework", "status",
                         "risk_score", "risk_level", "remediation"]
        for k in required_keys:
            self.assertIn(k, d)


class TestRiskLevel(unittest.TestCase):
    """Test RiskLevel score mapping."""

    def test_critical_range(self):
        self.assertEqual(RiskLevel.from_score(25), RiskLevel.CRITICAL)
        self.assertEqual(RiskLevel.from_score(20), RiskLevel.CRITICAL)

    def test_high_range(self):
        self.assertEqual(RiskLevel.from_score(19), RiskLevel.HIGH)
        self.assertEqual(RiskLevel.from_score(15), RiskLevel.HIGH)

    def test_medium_range(self):
        self.assertEqual(RiskLevel.from_score(14), RiskLevel.MEDIUM)
        self.assertEqual(RiskLevel.from_score(10), RiskLevel.MEDIUM)

    def test_low_range(self):
        self.assertEqual(RiskLevel.from_score(9), RiskLevel.LOW)
        self.assertEqual(RiskLevel.from_score(5), RiskLevel.LOW)

    def test_info_range(self):
        self.assertEqual(RiskLevel.from_score(4), RiskLevel.INFO)
        self.assertEqual(RiskLevel.from_score(1), RiskLevel.INFO)

    def test_zero_is_info(self):
        self.assertEqual(RiskLevel.from_score(0), RiskLevel.INFO)

    def test_pass_gives_zero_score(self):
        """A PASS check should have risk_score 0."""
        check = CheckResult(
            control_id="AC-2", control_name="Test", framework="nist",
            status=CheckStatus.PASS, description="", details="",
            likelihood=5, impact=5,
        )
        self.assertEqual(check.risk_score, 0)

    def test_fail_gives_likelihood_times_impact(self):
        """A FAIL check risk score should be likelihood × impact."""
        check = CheckResult(
            control_id="AC-2", control_name="Test", framework="nist",
            status=CheckStatus.FAIL, description="", details="",
            likelihood=4, impact=5,
        )
        self.assertEqual(check.risk_score, 20)
        self.assertEqual(check.risk_level, RiskLevel.CRITICAL)


if __name__ == "__main__":
    unittest.main(verbosity=2)
