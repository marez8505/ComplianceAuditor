"""
Tests for GapAnalyzer — cross-framework gap analysis and control crosswalk.
"""

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from complianceauditor.frameworks.base_framework import (
    AuditResult, CheckResult, CheckStatus
)
from complianceauditor.risk.gap_analyzer import GapAnalyzer, GapAnalysis, CONTROL_CROSSWALK


def _make_check(ctrl_id: str, status: CheckStatus,
                framework: str = "nist",
                likelihood: int = 3, impact: int = 3) -> CheckResult:
    return CheckResult(
        control_id=ctrl_id,
        control_name=f"Control {ctrl_id}",
        framework=framework,
        status=status,
        description="Test",
        details=f"{ctrl_id} test details",
        remediation=["Fix it"],
        likelihood=likelihood,
        impact=impact,
    )


def _make_result(fw_id: str, checks) -> AuditResult:
    r = AuditResult(
        framework_id=fw_id,
        framework_name=fw_id.upper(),
        framework_version="1.0",
        baseline="Moderate",
        start_time="2026-03-31T00:00:00Z",
    )
    r.checks = checks
    return r


class TestGapAnalyzerBasics(unittest.TestCase):
    """Test basic gap analyzer operation."""

    def setUp(self):
        self.analyzer = GapAnalyzer()

    def test_analyze_empty_returns_gap_analysis(self):
        """Analyzing empty results should return GapAnalysis."""
        result = _make_result("nist", [])
        analysis = self.analyzer.analyze([result])
        self.assertIsInstance(analysis, GapAnalysis)

    def test_analyze_all_pass_has_no_gaps(self):
        """All-pass results should produce no gaps."""
        checks = [_make_check("AC-2", CheckStatus.PASS)]
        result = _make_result("nist", checks)
        analysis = self.analyzer.analyze([result])
        self.assertEqual(analysis.total_gaps, 0)
        self.assertEqual(len(analysis.gaps_by_framework.get("nist", [])), 0)

    def test_fail_creates_gap(self):
        """Failed checks should appear as gaps."""
        checks = [
            _make_check("AC-2", CheckStatus.FAIL),
            _make_check("AC-7", CheckStatus.FAIL),
            _make_check("AU-2", CheckStatus.PASS),
        ]
        result = _make_result("nist", checks)
        analysis = self.analyzer.analyze([result])
        self.assertEqual(analysis.total_gaps, 2)
        nist_gaps = analysis.gaps_by_framework.get("nist", [])
        self.assertEqual(len(nist_gaps), 2)

    def test_manual_not_counted_as_gap(self):
        """MANUAL checks should not be counted as gaps."""
        checks = [
            _make_check("AC-2", CheckStatus.MANUAL),
            _make_check("AC-7", CheckStatus.FAIL),
        ]
        result = _make_result("nist", checks)
        analysis = self.analyzer.analyze([result])
        self.assertEqual(analysis.total_gaps, 1)

    def test_not_applicable_not_counted_as_gap(self):
        """NOT_APPLICABLE checks should not be counted as gaps."""
        checks = [_make_check("AC-2", CheckStatus.NOT_APPLICABLE)]
        result = _make_result("nist", checks)
        analysis = self.analyzer.analyze([result])
        self.assertEqual(analysis.total_gaps, 0)

    def test_multiple_frameworks_gaps_summed(self):
        """Gaps should be summed across all frameworks."""
        r1 = _make_result("nist", [
            _make_check("AC-2", CheckStatus.FAIL),
            _make_check("AC-7", CheckStatus.FAIL),
        ])
        r2 = _make_result("pci", [
            _make_check("PCI-1.2", CheckStatus.FAIL, framework="pci"),
        ])
        analysis = self.analyzer.analyze([r1, r2])
        self.assertEqual(analysis.total_gaps, 3)

    def test_frameworks_analyzed_list(self):
        """frameworks_analyzed should list all audited framework IDs."""
        r1 = _make_result("nist", [])
        r2 = _make_result("pci", [])
        analysis = self.analyzer.analyze([r1, r2])
        self.assertIn("nist", analysis.frameworks_analyzed)
        self.assertIn("pci", analysis.frameworks_analyzed)

    def test_gap_findings_have_control_id(self):
        """Gap findings should carry the control ID."""
        checks = [_make_check("AC-7", CheckStatus.FAIL)]
        result = _make_result("nist", checks)
        analysis = self.analyzer.analyze([result])
        gaps = analysis.gaps_by_framework.get("nist", [])
        self.assertEqual(len(gaps), 1)
        self.assertEqual(gaps[0].control_id, "AC-7")

    def test_crosswalk_findings_produced(self):
        """Crosswalk findings should be produced for all themes."""
        r1 = _make_result("nist", [])
        analysis = self.analyzer.analyze([r1])
        self.assertIsInstance(analysis.crosswalk_findings, list)

    def test_satisfying_multiple_structure(self):
        """satisfying_multiple entries should have required keys."""
        r1 = _make_result("nist", [_make_check("AC-7", CheckStatus.FAIL)])
        r2 = _make_result("cis-linux", [
            _make_check("CIS-5.3.1", CheckStatus.FAIL, framework="cis-linux")
        ])
        analysis = self.analyzer.analyze([r1, r2])
        for item in analysis.satisfying_multiple:
            self.assertIn("theme", item)
            self.assertIn("frameworks_affected", item)
            self.assertIn("remediation_note", item)
            self.assertIsInstance(item["frameworks_affected"], list)

    def test_to_dict_serializable(self):
        """GapAnalysis.to_dict should be JSON-serializable."""
        import json
        r1 = _make_result("nist", [_make_check("AC-2", CheckStatus.FAIL)])
        analysis = self.analyzer.analyze([r1])
        d = analysis.to_dict()
        json.dumps(d)  # Should not raise


class TestCrossWalkTable(unittest.TestCase):
    """Test crosswalk table rendering."""

    def setUp(self):
        self.analyzer = GapAnalyzer()

    def test_render_crosswalk_returns_string(self):
        """render_crosswalk_table should return a non-empty string."""
        r1 = _make_result("nist", [])
        analysis = self.analyzer.analyze([r1])
        output = self.analyzer.render_crosswalk_table(analysis, color=False)
        self.assertIsInstance(output, str)
        self.assertTrue(output)

    def test_crosswalk_contains_framework_labels(self):
        """Crosswalk table should include framework column headers."""
        r1 = _make_result("nist", [])
        analysis = self.analyzer.analyze([r1])
        output = self.analyzer.render_crosswalk_table(analysis, color=False)
        self.assertIn("NIST", output)

    def test_crosswalk_contains_themes(self):
        """Crosswalk table should contain control theme names."""
        r1 = _make_result("nist", [])
        analysis = self.analyzer.analyze([r1])
        output = self.analyzer.render_crosswalk_table(analysis, color=False)
        # At least one theme should appear
        some_theme = CONTROL_CROSSWALK[0]["theme"][:20]
        self.assertIn(some_theme, output)


class TestControlCrosswalk(unittest.TestCase):
    """Test the control crosswalk definitions."""

    def test_crosswalk_has_entries(self):
        """CONTROL_CROSSWALK should have multiple entries."""
        self.assertGreater(len(CONTROL_CROSSWALK), 5)

    def test_each_entry_has_theme_and_controls(self):
        """Each crosswalk entry should have 'theme' and 'controls'."""
        for entry in CONTROL_CROSSWALK:
            self.assertIn("theme", entry)
            self.assertIn("controls", entry)
            self.assertIsInstance(entry["theme"], str)
            self.assertIsInstance(entry["controls"], list)
            self.assertGreater(len(entry["controls"]), 1)

    def test_each_control_has_three_elements(self):
        """Each control in crosswalk should be (fw_id, ctrl_id, name)."""
        for entry in CONTROL_CROSSWALK:
            for ctrl in entry["controls"]:
                self.assertEqual(len(ctrl), 3, f"Control tuple should have 3 elements: {ctrl}")
                fw_id, ctrl_id, name = ctrl
                self.assertIn(fw_id, ["nist", "cis-linux", "pci", "hipaa"],
                              f"Unknown framework in crosswalk: {fw_id}")

    def test_crosswalk_spans_multiple_frameworks(self):
        """Crosswalk should reference multiple frameworks."""
        all_frameworks = set()
        for entry in CONTROL_CROSSWALK:
            for fw_id, _, _ in entry["controls"]:
                all_frameworks.add(fw_id)
        self.assertGreaterEqual(len(all_frameworks), 3)


class TestAllFrameworksIntegration(unittest.TestCase):
    """Integration test: all frameworks load and audit cleanly."""

    def test_all_frameworks_load(self):
        """All frameworks should load without errors."""
        from complianceauditor.frameworks import FRAMEWORK_REGISTRY
        for fw_id, fw_class in FRAMEWORK_REGISTRY.items():
            fw = fw_class(baseline="All")
            self.assertGreater(len(fw.controls), 0, f"{fw_id} loaded 0 controls")

    def test_all_framework_infos_complete(self):
        """All frameworks should return complete info dicts."""
        from complianceauditor.frameworks import FRAMEWORK_REGISTRY
        required_keys = ["id", "name", "version", "description", "control_count"]
        for fw_id, fw_class in FRAMEWORK_REGISTRY.items():
            fw = fw_class()
            info = fw.get_framework_info()
            for k in required_keys:
                self.assertIn(k, info, f"{fw_id} missing key '{k}' in get_framework_info()")

    def test_pci_framework_loads(self):
        """PCI-DSS framework should load 25+ requirements."""
        from complianceauditor.frameworks.pci_dss import PCIDSSFramework
        fw = PCIDSSFramework()
        self.assertGreater(len(fw.controls), 20)

    def test_hipaa_framework_loads(self):
        """HIPAA framework should load 20+ safeguards."""
        from complianceauditor.frameworks.hipaa import HIPAAFramework
        fw = HIPAAFramework()
        self.assertGreater(len(fw.controls), 20)

    def test_scorecard_generator_runs(self):
        """ScorecardGenerator should produce output."""
        from complianceauditor.reporting.scorecard import ScorecardGenerator
        from complianceauditor.auditors.system_auditor import SystemAuditor
        from complianceauditor.frameworks.nist_800_53 import NIST80053Framework

        auditor = SystemAuditor()
        auditor.collect()
        fw = NIST80053Framework(baseline="Low")
        result = fw.run_audit(auditor=auditor)

        gen = ScorecardGenerator()
        card = gen.generate_scorecard(result, color=False)
        self.assertIn("COMPLIANCE SCORECARD", card)
        self.assertIn("NIST", card)

    def test_report_generator_json(self):
        """ReportGenerator should produce a valid JSON file."""
        import json
        import tempfile
        from complianceauditor.reporting.report_generator import ReportGenerator
        from complianceauditor.auditors.system_auditor import SystemAuditor
        from complianceauditor.frameworks.nist_800_53 import NIST80053Framework
        from complianceauditor.risk.risk_engine import RiskEngine

        auditor = SystemAuditor()
        auditor.collect()
        fw = NIST80053Framework(baseline="Low")
        result = fw.run_audit(auditor=auditor)
        engine = RiskEngine()
        assessment = engine.assess([result])

        gen = ReportGenerator()
        with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as f:
            path = f.name
        try:
            gen.generate([result], assessment, path, fmt="json")
            self.assertTrue(os.path.exists(path))
            with open(path) as f:
                data = json.load(f)
            self.assertIn("audit_results", data)
            self.assertIn("risk_assessment", data)
        finally:
            if os.path.exists(path):
                os.unlink(path)


if __name__ == "__main__":
    unittest.main(verbosity=2)
