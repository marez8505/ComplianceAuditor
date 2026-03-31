"""
Tests for the risk assessment engine, risk matrix, and audit trail.
"""

import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from complianceauditor.frameworks.base_framework import (
    AuditResult, CheckResult, CheckStatus, RiskLevel
)
from complianceauditor.risk.risk_engine import RiskEngine, RiskAssessment, RiskFinding
from complianceauditor.risk.risk_matrix import RiskMatrix
from complianceauditor.audit_trail import AuditTrail, AuditTrailEntry


def _make_check(ctrl_id: str, status: CheckStatus,
                likelihood: int = 3, impact: int = 3) -> CheckResult:
    return CheckResult(
        control_id=ctrl_id,
        control_name=f"Control {ctrl_id}",
        framework="nist",
        status=status,
        description="Test control",
        details="Test details",
        remediation=["Step 1", "Step 2"],
        likelihood=likelihood,
        impact=impact,
    )


def _make_audit_result(fw_id: str = "nist",
                       checks=None) -> AuditResult:
    result = AuditResult(
        framework_id=fw_id,
        framework_name=f"Test Framework ({fw_id})",
        framework_version="1.0",
        baseline="Moderate",
        start_time="2026-03-31T00:00:00Z",
        end_time="2026-03-31T00:01:00Z",
    )
    if checks:
        result.checks = checks
    return result


class TestRiskEngine(unittest.TestCase):
    """Test risk score calculation and assessment."""

    def setUp(self):
        self.engine = RiskEngine()

    def test_empty_results(self):
        """Risk assessment of empty results should work."""
        result = _make_audit_result(checks=[])
        assessment = self.engine.assess([result])
        self.assertEqual(assessment.total_findings, 0)
        self.assertEqual(assessment.aggregate_score, 0)

    def test_pass_only_results(self):
        """All-pass results should produce no risk findings."""
        checks = [_make_check(f"AC-{i}", CheckStatus.PASS) for i in range(5)]
        result = _make_audit_result(checks=checks)
        assessment = self.engine.assess([result])
        self.assertEqual(assessment.total_findings, 0)
        self.assertEqual(len(assessment.critical), 0)
        self.assertEqual(len(assessment.high), 0)

    def test_critical_finding_detected(self):
        """A finding with score 20+ should be Critical."""
        checks = [_make_check("AC-2", CheckStatus.FAIL, likelihood=5, impact=5)]
        result = _make_audit_result(checks=checks)
        assessment = self.engine.assess([result])
        self.assertEqual(len(assessment.critical), 1)
        self.assertEqual(assessment.critical[0].risk_score, 25)

    def test_high_finding_detected(self):
        """A finding with score 15-19 should be High."""
        checks = [_make_check("AC-3", CheckStatus.FAIL, likelihood=3, impact=5)]
        result = _make_audit_result(checks=checks)
        assessment = self.engine.assess([result])
        self.assertEqual(len(assessment.high), 1)
        self.assertEqual(assessment.high[0].risk_score, 15)

    def test_medium_finding_detected(self):
        """A finding with score 10-14 should be Medium."""
        checks = [_make_check("AU-2", CheckStatus.FAIL, likelihood=2, impact=5)]
        result = _make_audit_result(checks=checks)
        assessment = self.engine.assess([result])
        self.assertEqual(len(assessment.medium), 1)
        self.assertEqual(assessment.medium[0].risk_score, 10)

    def test_low_finding_detected(self):
        """A finding with score 5-9 should be Low."""
        checks = [_make_check("CM-2", CheckStatus.FAIL, likelihood=1, impact=5)]
        result = _make_audit_result(checks=checks)
        assessment = self.engine.assess([result])
        self.assertEqual(len(assessment.low), 1)
        self.assertEqual(assessment.low[0].risk_score, 5)

    def test_info_finding_detected(self):
        """A finding with score 1-4 should be Info."""
        checks = [_make_check("SI-5", CheckStatus.FAIL, likelihood=1, impact=1)]
        result = _make_audit_result(checks=checks)
        assessment = self.engine.assess([result])
        self.assertEqual(len(assessment.info), 1)
        self.assertEqual(assessment.info[0].risk_score, 1)

    def test_aggregate_score_sums_fail_scores(self):
        """Aggregate score should be sum of all failed check scores."""
        checks = [
            _make_check("AC-2", CheckStatus.FAIL, 5, 5),   # 25
            _make_check("AC-3", CheckStatus.FAIL, 3, 3),   # 9
            _make_check("AC-7", CheckStatus.PASS, 3, 4),   # 0 (pass)
        ]
        result = _make_audit_result(checks=checks)
        assessment = self.engine.assess([result])
        self.assertEqual(assessment.aggregate_score, 34)

    def test_manual_checks_excluded(self):
        """MANUAL checks should not contribute to risk findings."""
        checks = [_make_check("AC-2", CheckStatus.MANUAL, 5, 5)]
        result = _make_audit_result(checks=checks)
        assessment = self.engine.assess([result])
        self.assertEqual(assessment.total_findings, 0)

    def test_na_checks_excluded(self):
        """NOT_APPLICABLE checks should not contribute to risk findings."""
        checks = [_make_check("AC-2", CheckStatus.NOT_APPLICABLE, 5, 5)]
        result = _make_audit_result(checks=checks)
        assessment = self.engine.assess([result])
        self.assertEqual(assessment.total_findings, 0)

    def test_findings_sorted_by_score_descending(self):
        """All findings should be sorted by risk score descending."""
        checks = [
            _make_check("AC-2", CheckStatus.FAIL, 1, 2),   # 2
            _make_check("AC-3", CheckStatus.FAIL, 4, 5),   # 20
            _make_check("AC-6", CheckStatus.FAIL, 2, 3),   # 6
        ]
        result = _make_audit_result(checks=checks)
        assessment = self.engine.assess([result])
        all_findings = assessment.critical + assessment.high + assessment.medium + assessment.low + assessment.info
        scores = [f.risk_score for f in all_findings]
        self.assertEqual(scores, sorted(scores, reverse=True))

    def test_multiple_frameworks_aggregated(self):
        """Assessment with multiple frameworks should aggregate correctly."""
        r1 = _make_audit_result("nist", [_make_check("AC-2", CheckStatus.FAIL, 5, 5)])
        r2 = _make_audit_result("pci", [_make_check("PCI-1.2", CheckStatus.FAIL, 3, 4)])
        assessment = self.engine.assess([r1, r2])
        self.assertEqual(len(assessment.frameworks), 2)
        self.assertIn("nist", assessment.frameworks)
        self.assertIn("pci", assessment.frameworks)
        self.assertEqual(assessment.total_findings, 2)

    def test_per_framework_statistics(self):
        """per_framework should have stats for each audited framework."""
        checks = [_make_check("AC-2", CheckStatus.FAIL, 3, 4)]
        result = _make_audit_result("nist", checks)
        assessment = self.engine.assess([result])
        self.assertIn("nist", assessment.per_framework)
        fw_stats = assessment.per_framework["nist"]
        self.assertIn("compliance_percentage", fw_stats)
        self.assertIn("aggregate_risk_score", fw_stats)

    def test_overall_risk_level_critical_when_critical_present(self):
        """overall_risk_level should be CRITICAL if any critical finding exists."""
        checks = [_make_check("AC-2", CheckStatus.FAIL, 5, 5)]  # Score 25
        result = _make_audit_result(checks=checks)
        assessment = self.engine.assess([result])
        self.assertEqual(assessment.overall_risk_level, "CRITICAL")

    def test_assessment_to_dict(self):
        """to_dict should produce JSON-serializable output."""
        checks = [_make_check("AC-2", CheckStatus.FAIL, 3, 4)]
        result = _make_audit_result(checks=checks)
        assessment = self.engine.assess([result])
        d = assessment.to_dict()
        json.dumps(d)  # Should not raise

    def test_score_to_label(self):
        """score_to_label should return human-readable string."""
        label = self.engine.score_to_label(5, 5)
        self.assertIn("CRITICAL", label)
        label2 = self.engine.score_to_label(1, 1)
        self.assertIn("INFO", label2)


class TestRiskMatrix(unittest.TestCase):
    """Test risk heat map rendering."""

    def setUp(self):
        self.matrix = RiskMatrix()
        self.engine = RiskEngine()

    def test_render_returns_string(self):
        """render() should return a non-empty string."""
        result = _make_audit_result(
            checks=[_make_check("AC-2", CheckStatus.FAIL, 4, 5)]
        )
        assessment = self.engine.assess([result])
        output = self.matrix.render(assessment, color=False)
        self.assertIsInstance(output, str)
        self.assertTrue(output)

    def test_render_contains_grid_labels(self):
        """Risk matrix should contain L= and I= labels."""
        result = _make_audit_result(checks=[])
        assessment = self.engine.assess([result])
        output = self.matrix.render(assessment, color=False)
        self.assertIn("I=1", output)
        self.assertIn("L=1", output)
        self.assertIn("RISK HEAT MAP", output)

    def test_summary_table_returns_string(self):
        """Summary table should return a string."""
        result = _make_audit_result(
            checks=[_make_check("AC-2", CheckStatus.FAIL, 3, 3)]
        )
        assessment = self.engine.assess([result])
        output = self.matrix.render_summary_table(assessment, color=False)
        self.assertIsInstance(output, str)
        self.assertIn("RISK SUMMARY", output)


class TestAuditTrail(unittest.TestCase):
    """Test audit trail logging and hash chain verification."""

    def setUp(self):
        self.trail = AuditTrail()

    def test_empty_trail_valid(self):
        """Empty trail should verify as valid."""
        result = self.trail.verify_chain()
        self.assertTrue(result["valid"])
        self.assertEqual(result["entries_verified"], 0)

    def test_log_audit_start(self):
        """log_audit_start should add an entry."""
        self.trail.log_audit_start("nist")
        self.assertEqual(len(self.trail), 1)

    def test_log_audit_end(self):
        """log_audit_end should add an entry."""
        self.trail.log_audit_end("nist", checks_run=10, passed=8, failed=2)
        self.assertEqual(len(self.trail), 1)

    def test_log_check(self):
        """log_check should add an entry."""
        self.trail.log_check("nist", "AC-2", "PASS", "Check passed")
        self.assertEqual(len(self.trail), 1)

    def test_log_error(self):
        """log_error should add an entry."""
        self.trail.log_error("nist_audit", "Connection refused")
        self.assertEqual(len(self.trail), 1)

    def test_sequence_numbers_incremental(self):
        """Sequence numbers should be incremental starting at 1."""
        self.trail.log_audit_start("nist")
        self.trail.log_check("nist", "AC-2", "PASS")
        self.trail.log_audit_end("nist")
        seqs = [e.sequence for e in self.trail.entries]
        self.assertEqual(seqs, [1, 2, 3])

    def test_chain_verifies_after_multiple_entries(self):
        """Hash chain should verify after adding multiple entries."""
        self.trail.log_audit_start("nist")
        for i in range(10):
            self.trail.log_check("nist", f"AC-{i}", "PASS")
        self.trail.log_audit_end("nist")
        result = self.trail.verify_chain()
        self.assertTrue(result["valid"])
        self.assertEqual(result["entries_verified"], 12)

    def test_hash_chaining_detects_tampering(self):
        """Modifying an entry should invalidate the hash chain."""
        self.trail.log_audit_start("nist")
        self.trail.log_check("nist", "AC-2", "PASS")
        # Tamper with the first entry's hash
        self.trail.entries[0].entry_hash = "deadbeef" * 8
        result = self.trail.verify_chain()
        self.assertFalse(result["valid"])
        self.assertIsNotNone(result["broken_at"])

    def test_save_and_load(self):
        """Trail should save to JSON and be readable."""
        self.trail.log_audit_start("nist")
        self.trail.log_check("nist", "AC-7", "FAIL", "Lockout not configured")
        self.trail.log_audit_end("nist", checks_run=1, passed=0, failed=1)

        with tempfile.NamedTemporaryFile(suffix=".json", delete=False, mode="w") as f:
            path = f.name

        try:
            self.trail.save(path)
            self.assertTrue(os.path.exists(path))
            with open(path) as f:
                data = json.load(f)
            self.assertIn("entries", data)
            self.assertEqual(data["entry_count"], 3)
            self.assertEqual(len(data["entries"]), 3)
        finally:
            os.unlink(path)

    def test_entry_to_dict_has_required_keys(self):
        """Entry to_dict should include all required fields."""
        self.trail.log_check("nist", "AC-2", "PASS")
        entry = self.trail.entries[0]
        d = entry.to_dict()
        required = ["sequence", "timestamp", "event_type", "actor", "action",
                    "resource", "outcome", "hostname", "previous_hash", "entry_hash"]
        for k in required:
            self.assertIn(k, d)

    def test_render_table_returns_string(self):
        """render_table should return a non-empty string."""
        self.trail.log_audit_start("nist")
        self.trail.log_check("nist", "AC-2", "PASS")
        output = self.trail.render_table(color=False)
        self.assertIsInstance(output, str)
        self.assertIn("AUDIT TRAIL", output)

    def test_sha256_hash_is_64_chars(self):
        """SHA-256 hash should be 64 hex characters."""
        self.trail.log_audit_start("nist")
        entry = self.trail.entries[0]
        self.assertEqual(len(entry.entry_hash), 64)
        # Should be valid hex
        int(entry.entry_hash, 16)


if __name__ == "__main__":
    unittest.main(verbosity=2)
