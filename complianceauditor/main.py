"""
ComplianceAuditor CLI

Usage:
  python -m complianceauditor audit --framework nist --baseline moderate
  python -m complianceauditor audit --framework cis-linux --output results.json
  python -m complianceauditor audit --all --output full_audit.json
  python -m complianceauditor check --control AC-2 --framework nist
  python -m complianceauditor risk --input results.json
  python -m complianceauditor compare --frameworks nist,pci,hipaa
  python -m complianceauditor report --input results.json --format html --type full
  python -m complianceauditor report --input results.json --format html --type executive
  python -m complianceauditor demo
"""

import argparse
import json
import os
import sys
from datetime import datetime
from typing import Any, Dict, List, Optional

from .audit_trail import AuditTrail
from .auditors.system_auditor import SystemAuditor
from .frameworks import FRAMEWORK_REGISTRY
from .frameworks.base_framework import AuditResult, CheckStatus
from .reporting.report_generator import ReportGenerator
from .reporting.scorecard import ScorecardGenerator
from .risk.gap_analyzer import GapAnalyzer
from .risk.risk_engine import RiskEngine
from .risk.risk_matrix import RiskMatrix
from .utils import (
    bold, error, info, print_banner, success, warn,
    format_compliance_bar, parse_framework_list, system_info_summary,
)

_RED = "\033[91m"
_GREEN = "\033[92m"
_YELLOW = "\033[33m"
_ORANGE = "\033[93m"
_BLUE = "\033[94m"
_CYAN = "\033[96m"
_BOLD = "\033[1m"
_RESET = "\033[0m"


# ------------------------------------------------------------------ #
# CLI entry point                                                     #
# ------------------------------------------------------------------ #

def main(argv: Optional[List[str]] = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    if not hasattr(args, "command") or args.command is None:
        print_banner()
        parser.print_help()
        return 0

    commands = {
        "audit": cmd_audit,
        "check": cmd_check,
        "risk": cmd_risk,
        "compare": cmd_compare,
        "report": cmd_report,
        "demo": cmd_demo,
    }

    handler = commands.get(args.command)
    if handler is None:
        print(error(f"Unknown command: {args.command}"))
        return 1

    return handler(args)


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="complianceauditor",
        description="ComplianceAuditor — Security Compliance Auditing Framework",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python -m complianceauditor demo
  python -m complianceauditor audit --framework nist --baseline moderate
  python -m complianceauditor audit --framework cis-linux --output cis_results.json
  python -m complianceauditor audit --all --output full_audit.json
  python -m complianceauditor check --control AC-7 --framework nist
  python -m complianceauditor risk --input full_audit.json
  python -m complianceauditor compare --frameworks nist,pci,hipaa
  python -m complianceauditor report --input full_audit.json --format html --type full
  python -m complianceauditor report --input full_audit.json --format html --type executive
        """,
    )
    sub = parser.add_subparsers(dest="command")

    # audit
    audit_p = sub.add_parser("audit", help="Run a compliance audit against one or all frameworks")
    audit_p.add_argument(
        "--framework", "-f",
        choices=["nist", "cis-linux", "pci", "hipaa"],
        help="Framework to audit against",
    )
    audit_p.add_argument(
        "--all", "-a", action="store_true",
        help="Audit against all frameworks",
    )
    audit_p.add_argument(
        "--baseline", "-b",
        default="Moderate",
        choices=["Low", "Moderate", "High", "Level 1", "Level 2", "All"],
        help="Control baseline/profile (default: Moderate)",
    )
    audit_p.add_argument(
        "--output", "-o",
        default=None,
        help="Output file for audit results (JSON)",
    )
    audit_p.add_argument(
        "--trail", "-t",
        default=None,
        help="Audit trail output file",
    )
    audit_p.add_argument(
        "--no-scorecard", action="store_true",
        help="Skip printing the scorecard",
    )

    # check
    check_p = sub.add_parser("check", help="Check a single control")
    check_p.add_argument("--control", "-c", required=True, help="Control ID (e.g. AC-7, CIS-5.2.8)")
    check_p.add_argument(
        "--framework", "-f",
        choices=["nist", "cis-linux", "pci", "hipaa"],
        default="nist",
        help="Framework containing the control",
    )

    # risk
    risk_p = sub.add_parser("risk", help="Run risk assessment on saved audit results")
    risk_p.add_argument("--input", "-i", required=True, help="JSON audit results file")
    risk_p.add_argument("--heatmap", action="store_true", default=True,
                        help="Show risk heat map (default: on)")

    # compare
    compare_p = sub.add_parser("compare", help="Compare control overlaps across frameworks")
    compare_p.add_argument(
        "--frameworks", "-f",
        default="nist,cis-linux,pci,hipaa",
        help="Comma-separated framework list (default: all)",
    )
    compare_p.add_argument("--input", "-i", default=None,
                           help="Optional pre-run audit JSON to show gap analysis")

    # report
    report_p = sub.add_parser("report", help="Generate HTML or JSON audit report")
    report_p.add_argument("--input", "-i", required=True, help="JSON audit results file")
    report_p.add_argument(
        "--format", dest="fmt", default="html",
        choices=["html", "json"],
        help="Report format (default: html)",
    )
    report_p.add_argument(
        "--type", dest="report_type", default="full",
        choices=["full", "executive"],
        help="Report type (default: full)",
    )
    report_p.add_argument("--output", "-o", default=None, help="Output file path")

    # demo
    sub.add_parser("demo", help="Run a demonstration audit on this system")

    return parser


# ------------------------------------------------------------------ #
# audit command                                                       #
# ------------------------------------------------------------------ #

def cmd_audit(args: argparse.Namespace) -> int:
    print_banner()

    if not args.all and not args.framework:
        print(error("Specify --framework or --all"))
        return 1

    frameworks_to_run = (
        list(FRAMEWORK_REGISTRY.keys()) if args.all
        else [args.framework]
    )

    print(f"{_BOLD}System:{_RESET} {system_info_summary()}")
    print(f"{_BOLD}Baseline:{_RESET} {args.baseline}")
    print(f"{_BOLD}Frameworks:{_RESET} {', '.join(frameworks_to_run)}\n")

    # Collect system data once — shared across all frameworks
    print(info("Collecting system configuration data..."))
    auditor = SystemAuditor()
    auditor.collect()
    print(success(f"System data collected ({len(auditor.system_info)} categories)"))

    trail = AuditTrail(trail_file=args.trail)
    scorecard_gen = ScorecardGenerator()
    audit_results = []

    for fw_id in frameworks_to_run:
        fw_class = FRAMEWORK_REGISTRY[fw_id]
        fw = fw_class(baseline=args.baseline)
        fw_info = fw.get_framework_info()

        print(f"\n{_BOLD}{_CYAN}▶ Running {fw_info['name']} audit...{_RESET}")
        trail.log_audit_start(fw_id)
        trail.log_framework_loaded(fw_id, fw_info["control_count"])

        result = fw.run_audit(auditor=auditor)

        trail.log_audit_end(
            fw_id,
            checks_run=result.total_checks,
            passed=result.passed,
            failed=result.failed,
        )
        audit_results.append(result)

        # Print scorecard
        if not args.no_scorecard:
            scorecard = scorecard_gen.generate_scorecard(result)
            print(scorecard)

    # Save JSON output
    if args.output:
        output_path = args.output
        report_data = {
            "generated_at": datetime.utcnow().isoformat() + "Z",
            "generator": "ComplianceAuditor v1.0.0",
            "audit_results": [r.to_dict() for r in audit_results],
        }
        with open(output_path, "w") as f:
            json.dump(report_data, f, indent=2)
        print(f"\n{success(f'Audit results saved to: {output_path}')}")

    # Save audit trail
    if args.trail:
        trail.save(args.trail)
        print(success(f"Audit trail saved to: {args.trail}"))

    # Print multi-scorecard summary if multiple frameworks
    if len(audit_results) > 1:
        print(scorecard_gen.generate_multi_scorecard(audit_results))

    return 0


# ------------------------------------------------------------------ #
# check command                                                       #
# ------------------------------------------------------------------ #

def cmd_check(args: argparse.Namespace) -> int:
    print_banner()
    control_id = args.control.upper()
    fw_id = args.framework

    print(f"{_BOLD}Checking control:{_RESET} {control_id} in {fw_id.upper()}\n")

    fw_class = FRAMEWORK_REGISTRY.get(fw_id)
    if not fw_class:
        print(error(f"Unknown framework: {fw_id}"))
        return 1

    fw = fw_class(baseline="All")
    control = fw.get_control_by_id(control_id)
    if not control:
        print(error(f"Control '{control_id}' not found in {fw_id}"))
        print(info("Tip: Try running 'audit' to see all available controls"))
        return 1

    print(f"{_BOLD}Control:{_RESET}     {control.get('id')} — {control.get('name') or control.get('title')}")
    print(f"{_BOLD}Framework:{_RESET}   {fw.get_framework_info()['name']}")
    print(f"{_BOLD}Description:{_RESET} {control.get('description', 'N/A')}")
    print(f"{_BOLD}Priority:{_RESET}    {control.get('priority', 'N/A')}")
    print(f"{_BOLD}Likelihood:{_RESET}  {control.get('likelihood', 'N/A')} / 5")
    print(f"{_BOLD}Impact:{_RESET}      {control.get('impact', 'N/A')} / 5")
    risk_score = control.get('likelihood', 1) * control.get('impact', 1)
    print(f"{_BOLD}Risk Score:{_RESET}  {risk_score} / 25")

    print(f"\n{_BOLD}Running check...{_RESET}")
    auditor = SystemAuditor()
    auditor.collect()
    result = fw.run_audit(auditor=auditor)

    for check in result.checks:
        if check.control_id == control_id:
            status_color = _GREEN if check.status == CheckStatus.PASS else (
                _RED if check.status == CheckStatus.FAIL else _YELLOW
            )
            print(f"\n{_BOLD}Status:{_RESET}  {status_color}{check.status.value}{_RESET}")
            print(f"{_BOLD}Details:{_RESET} {check.details}")
            if check.status == CheckStatus.FAIL and check.remediation:
                print(f"\n{_BOLD}{_YELLOW}Remediation Steps:{_RESET}")
                for i, step in enumerate(check.remediation, 1):
                    print(f"  {i}. {step}")
            if check.references:
                print(f"\n{_BOLD}References:{_RESET}")
                for ref in check.references:
                    print(f"  • {ref}")
            break
    else:
        print(warn(f"Check for {control_id} was not executed in this run."))

    return 0


# ------------------------------------------------------------------ #
# risk command                                                        #
# ------------------------------------------------------------------ #

def cmd_risk(args: argparse.Namespace) -> int:
    print_banner()

    if not os.path.exists(args.input):
        print(error(f"File not found: {args.input}"))
        return 1

    with open(args.input) as f:
        data = json.load(f)

    audit_results = _load_audit_results(data)
    if not audit_results:
        print(error("No audit results found in input file"))
        return 1

    print(f"{_BOLD}Risk Assessment — {len(audit_results)} framework(s){_RESET}\n")

    engine = RiskEngine()
    assessment = engine.assess(audit_results)
    matrix = RiskMatrix()

    # Print risk heat map
    print(matrix.render(assessment))
    print(matrix.render_summary_table(assessment))

    # Print top critical and high findings
    top_findings = (assessment.critical + assessment.high)[:10]
    if top_findings:
        print(f"\n{_BOLD}{_RED}TOP RISK FINDINGS (Critical & High):{_RESET}")
        print("─" * 80)
        for i, f in enumerate(top_findings, 1):
            level_color = _RED if f.risk_level == "CRITICAL" else _ORANGE
            print(f"\n{i}. {level_color}[{f.risk_level}]{_RESET} {f.control_id} — {f.control_name}")
            print(f"   Framework: {f.framework} | Score: {f.risk_score}/25 "
                  f"(L={f.likelihood}×I={f.impact})")
            print(f"   Finding:   {f.details[:100]}")
            if f.remediation:
                print(f"   Fix:       {f.remediation[0][:100]}")
    else:
        print(f"\n{_GREEN}No Critical or High risk findings.{_RESET}")

    print(f"\n{_BOLD}Overall Risk Level:{_RESET} {assessment.overall_risk_level}")
    print(f"{_BOLD}Total Risk Score:{_RESET}  {assessment.aggregate_score}")

    return 0


# ------------------------------------------------------------------ #
# compare command                                                     #
# ------------------------------------------------------------------ #

def cmd_compare(args: argparse.Namespace) -> int:
    print_banner()

    fw_ids = parse_framework_list(args.frameworks)
    print(f"{_BOLD}Comparing frameworks:{_RESET} {', '.join(fw_ids)}\n")

    audit_results = []

    if args.input and os.path.exists(args.input):
        # Use pre-run results
        with open(args.input) as f:
            data = json.load(f)
        audit_results = _load_audit_results(data)
        print(info(f"Loaded existing audit results from {args.input}"))
    else:
        # Run fresh audits
        print(info("Running fresh audits for comparison (this may take a moment)..."))
        auditor = SystemAuditor()
        auditor.collect()
        for fw_id in fw_ids:
            fw_class = FRAMEWORK_REGISTRY.get(fw_id)
            if not fw_class:
                continue
            fw = fw_class(baseline="All")
            print(f"  Auditing {fw.get_framework_info()['name']}...")
            result = fw.run_audit(auditor=auditor)
            audit_results.append(result)

    # Print compliance comparison
    scorecard_gen = ScorecardGenerator()
    if audit_results:
        print(scorecard_gen.generate_multi_scorecard(audit_results))

    # Gap analysis
    analyzer = GapAnalyzer()
    analysis = analyzer.analyze(audit_results)
    print(analyzer.render_crosswalk_table(analysis))

    # Control overlap statistics
    print(f"\n{_BOLD}CROSS-FRAMEWORK OVERLAP STATISTICS{_RESET}")
    print("─" * 60)
    print(f"Total compliance gaps found:       {analysis.total_gaps}")
    print(f"Cross-framework themes analyzed:   {len(analysis.crosswalk_findings)}")
    print(f"High-value remediation targets:    {len(analysis.satisfying_multiple)}")
    print()
    print(f"{_BOLD}Note on control equivalencies:{_RESET}")
    print("  NIST AC-7   ≈ CIS-5.3.1   ≈ PCI-8.3     ≈ HIPAA-164.312(d)")
    print("    → Account lockout / Failed login attempt policy")
    print("  NIST AU-2   ≈ CIS-4.1.1   ≈ PCI-10.1    ≈ HIPAA-164.312(b)")
    print("    → Audit event logging requirements")
    print("  NIST SC-7   ≈ CIS-3.1.1   ≈ PCI-1.2     ≈ HIPAA-164.312(e)(1)")
    print("    → Network boundary protection / firewall")
    print("  NIST IA-5   ≈ CIS-5.4.1   ≈ PCI-8.3     ≈ HIPAA-164.312(d)")
    print("    → Password policy / authenticator management")
    print("  NIST AC-6   ≈ CIS-6.2.3   ≈ PCI-7.1     ≈ HIPAA-164.308(a)(4)")
    print("    → Least privilege / access restriction")

    return 0


# ------------------------------------------------------------------ #
# report command                                                      #
# ------------------------------------------------------------------ #

def cmd_report(args: argparse.Namespace) -> int:
    print_banner()

    if not os.path.exists(args.input):
        print(error(f"Input file not found: {args.input}"))
        return 1

    with open(args.input) as f:
        data = json.load(f)

    audit_results = _load_audit_results(data)
    if not audit_results:
        print(error("No audit results in input file"))
        return 1

    # Compute risk assessment
    engine = RiskEngine()
    risk_assessment = engine.assess(audit_results)

    # Determine output path
    if args.output:
        output_path = args.output
    else:
        ts = datetime.utcnow().strftime("%Y%m%d_%H%M%S")
        ext = args.fmt
        output_path = f"compliance_report_{args.report_type}_{ts}.{ext}"

    print(f"Generating {args.report_type} {args.fmt.upper()} report...")
    generator = ReportGenerator()
    written_path = generator.generate(
        audit_results=audit_results,
        risk_assessment=risk_assessment,
        output_path=output_path,
        fmt=args.fmt,
        report_type=args.report_type,
    )
    print(success(f"Report saved to: {written_path}"))
    print(info(f"Type: {args.report_type.upper()} | Format: {args.fmt.upper()}"))
    print(info(f"Frameworks: {', '.join(r.framework_name for r in audit_results)}"))

    return 0


# ------------------------------------------------------------------ #
# demo command                                                        #
# ------------------------------------------------------------------ #

def cmd_demo(args: argparse.Namespace) -> int:
    """Run a full demonstration audit showing all ComplianceAuditor features."""
    print_banner()
    print(f"{_BOLD}{_CYAN}DEMONSTRATION MODE — Running live audit on this system{_RESET}\n")
    print(f"System: {system_info_summary()}\n")

    print("─" * 70)
    print(f"{_BOLD}STEP 1: Collecting system configuration{_RESET}")
    print("─" * 70)

    auditor = SystemAuditor()
    data = auditor.collect()
    categories = list(data.keys())
    for cat in categories:
        val = data[cat]
        summary = (
            f"{len(val)} entries" if isinstance(val, (list, dict))
            else str(val)[:50]
        )
        print(f"  ✓ {cat:<30} {summary}")

    print(f"\n{_BOLD}STEP 2: Running NIST 800-53 audit (Moderate baseline){_RESET}")
    print("─" * 70)

    trail = AuditTrail()
    trail.log_audit_start("nist-demo")

    nist_fw = FRAMEWORK_REGISTRY["nist"](baseline="Moderate")
    nist_result = nist_fw.run_audit(auditor=auditor)
    trail.log_audit_end("nist-demo", checks_run=nist_result.total_checks,
                        passed=nist_result.passed, failed=nist_result.failed)

    scorecard_gen = ScorecardGenerator()
    print(scorecard_gen.generate_scorecard(nist_result))

    print(f"\n{_BOLD}STEP 3: Running CIS Linux Benchmark (Level 1){_RESET}")
    print("─" * 70)
    trail.log_audit_start("cis-demo")

    cis_fw = FRAMEWORK_REGISTRY["cis-linux"](baseline="Level 1")
    cis_result = cis_fw.run_audit(auditor=auditor)
    trail.log_audit_end("cis-demo", checks_run=cis_result.total_checks,
                        passed=cis_result.passed, failed=cis_result.failed)

    print(scorecard_gen.generate_scorecard(cis_result))

    print(f"\n{_BOLD}STEP 4: Risk Assessment{_RESET}")
    print("─" * 70)

    engine = RiskEngine()
    assessment = engine.assess([nist_result, cis_result])
    matrix = RiskMatrix()
    print(matrix.render(assessment))
    print(matrix.render_summary_table(assessment))

    print(f"\n{_BOLD}STEP 5: Gap Analysis & Cross-Framework Comparison{_RESET}")
    print("─" * 70)

    gap_analyzer = GapAnalyzer()
    analysis = gap_analyzer.analyze([nist_result, cis_result])
    print(gap_analyzer.render_crosswalk_table(analysis))

    print(f"\n{_BOLD}STEP 6: Audit Trail (tamper-evident log){_RESET}")
    print("─" * 70)

    for check in (nist_result.checks[:5]):
        trail.log_check("nist", check.control_id, check.status.value, check.details)

    print(trail.render_table(limit=10))
    verify = trail.verify_chain()
    if verify["valid"]:
        print(f"\n{_GREEN}✓ Audit trail hash chain verified ({verify['entries_verified']} entries){_RESET}")
    else:
        print(f"\n{_RED}✗ Audit trail integrity check failed: {verify.get('message')}{_RESET}")

    print(f"\n{_BOLD}STEP 7: Generating Reports{_RESET}")
    print("─" * 70)

    # Save audit results JSON
    audit_data = {
        "generated_at": datetime.utcnow().isoformat() + "Z",
        "generator": "ComplianceAuditor v1.0.0 (demo)",
        "audit_results": [nist_result.to_dict(), cis_result.to_dict()],
    }
    json_path = "demo_audit_results.json"
    with open(json_path, "w") as f:
        json.dump(audit_data, f, indent=2)
    print(success(f"JSON results: {json_path}"))

    # HTML full report
    generator = ReportGenerator()
    html_path = "demo_audit_report.html"
    generator.generate([nist_result, cis_result], assessment, html_path,
                       fmt="html", report_type="full")
    print(success(f"HTML full report: {html_path}"))

    # HTML executive report
    exec_path = "demo_executive_summary.html"
    generator.generate([nist_result, cis_result], assessment, exec_path,
                       fmt="html", report_type="executive")
    print(success(f"HTML executive: {exec_path}"))

    # Audit trail
    trail_path = "demo_audit_trail.json"
    trail.save(trail_path)
    print(success(f"Audit trail: {trail_path}"))

    # Final summary
    print(f"\n{'═' * 70}")
    print(f"  {_BOLD}{_CYAN}DEMO COMPLETE — Summary{_RESET}")
    print(f"{'═' * 70}")
    print(f"  NIST 800-53:  {format_compliance_bar(nist_result.compliance_percentage)}")
    print(f"  CIS Linux:    {format_compliance_bar(cis_result.compliance_percentage)}")
    print(f"  Overall Risk: {_RED if assessment.critical else _ORANGE if assessment.high else _GREEN}"
          f"{assessment.overall_risk_level}{_RESET}")
    print(f"  Critical:     {len(assessment.critical)}")
    print(f"  High:         {len(assessment.high)}")
    print(f"  Medium:       {len(assessment.medium)}")
    print(f"\n  Generated files:")
    print(f"    • {json_path}")
    print(f"    • {html_path}")
    print(f"    • {exec_path}")
    print(f"    • {trail_path}")
    print(f"{'═' * 70}\n")

    return 0


# ------------------------------------------------------------------ #
# Helpers                                                             #
# ------------------------------------------------------------------ #

def _load_audit_results(data: Dict[str, Any]) -> List[AuditResult]:
    """Reconstruct AuditResult objects from JSON data."""
    from .frameworks.base_framework import CheckResult

    results = []
    raw_results = data.get("audit_results", [])

    for raw in raw_results:
        ar = AuditResult(
            framework_id=raw.get("framework_id", "unknown"),
            framework_name=raw.get("framework_name", "Unknown"),
            framework_version=raw.get("framework_version", ""),
            baseline=raw.get("baseline", ""),
            start_time=raw.get("start_time", ""),
            end_time=raw.get("end_time", ""),
            metadata=raw.get("metadata", {}),
        )
        for c in raw.get("checks", []):
            try:
                status = CheckStatus(c.get("status", "ERROR"))
            except ValueError:
                status = CheckStatus.ERROR

            check = CheckResult(
                control_id=c.get("control_id", ""),
                control_name=c.get("control_name", ""),
                framework=c.get("framework", ""),
                status=status,
                description=c.get("description", ""),
                details=c.get("details", ""),
                remediation=c.get("remediation", []),
                likelihood=c.get("likelihood", 1),
                impact=c.get("impact", 1),
                timestamp=c.get("timestamp", ""),
                evidence=c.get("evidence", {}),
                references=c.get("references", []),
            )
            ar.checks.append(check)
        results.append(ar)

    return results


if __name__ == "__main__":
    sys.exit(main())
