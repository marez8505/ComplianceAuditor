"""
HIPAA Security Rule compliance framework implementation.

Covers Administrative, Physical, and Technical Safeguards under 45 CFR Part 164.
Technical controls are verified against the system; policy controls require manual review.
"""

from datetime import datetime
from typing import Any, Dict

from .base_framework import (
    AuditResult,
    BaseFramework,
    CheckResult,
    CheckStatus,
)


class HIPAAFramework(BaseFramework):
    """HIPAA Security Rule compliance framework."""

    FRAMEWORK_ID = "hipaa"
    FRAMEWORK_NAME = "HIPAA Security Rule"
    FRAMEWORK_VERSION = "45 CFR Part 164"
    DESCRIPTION = (
        "The HIPAA Security Rule (45 CFR Part 164) requires covered entities and "
        "business associates to implement administrative, physical, and technical "
        "safeguards to protect electronic Protected Health Information (ePHI)."
    )

    _TECHNICAL_CHECKS = {
        "check_unique_user_id": "_check_unique_user_id",
        "check_audit_controls": "_check_audit_controls",
        "check_integrity_controls": "_check_integrity_controls",
        "check_entity_authentication": "_check_entity_authentication",
        "check_transmission_security_hipaa": "_check_transmission_security_hipaa",
        "check_encryption": "_check_encryption",
    }

    _MANUAL_CHECKS = {
        "check_risk_analysis", "check_security_officer", "check_workforce_security",
        "check_access_management", "check_security_training",
        "check_incident_procedures", "check_contingency_plan",
        "check_periodic_evaluation", "check_facility_access", "check_workstation_use",
        "check_workstation_security", "check_device_media_controls",
        "check_emergency_access", "check_baa", "check_privacy_training",
        "check_sanctions_policy", "check_documentation_retention",
        "check_breach_notification", "check_activity_review",
    }

    def load_controls(self) -> None:
        data = self._load_json("hipaa_safeguards.json")
        self.controls = data.get("safeguards", [])

    def get_framework_info(self) -> Dict[str, Any]:
        return {
            "id": self.FRAMEWORK_ID,
            "name": self.FRAMEWORK_NAME,
            "version": self.FRAMEWORK_VERSION,
            "description": self.DESCRIPTION,
            "control_count": len(self.controls),
        }

    def run_audit(self, auditor=None) -> AuditResult:
        start_time = datetime.utcnow().isoformat() + "Z"

        if auditor is None:
            from ..auditors.system_auditor import SystemAuditor
            auditor = SystemAuditor()
            auditor.collect()

        result = AuditResult(
            framework_id=self.FRAMEWORK_ID,
            framework_name=self.FRAMEWORK_NAME,
            framework_version=self.FRAMEWORK_VERSION,
            baseline=self.baseline,
            start_time=start_time,
            metadata={"host": auditor.system_info.get("hostname", "unknown")},
        )

        for control in self.controls:
            check_id = control.get("check_id", "")
            method_name = self._TECHNICAL_CHECKS.get(check_id)

            if method_name and hasattr(self, method_name):
                try:
                    check = getattr(self, method_name)(control, auditor)
                except Exception as exc:
                    check = self._make_result(control, CheckStatus.ERROR, str(exc))
            elif check_id in self._MANUAL_CHECKS:
                category = control.get("category", "")
                required = control.get("required", True)
                req_label = "Required" if required else "Addressable"
                check = self._make_result(
                    control, CheckStatus.MANUAL,
                    f"[{category}] [{req_label}] This HIPAA safeguard requires manual review "
                    f"by a Privacy Officer or HIPAA compliance professional.",
                )
            else:
                check = self._make_result(control, CheckStatus.MANUAL, "Manual verification required.")

            result.checks.append(check)

        result.end_time = datetime.utcnow().isoformat() + "Z"
        return result

    # ------------------------------------------------------------------ #
    # Technical Safeguard Checks                                           #
    # ------------------------------------------------------------------ #

    def _check_unique_user_id(self, control: Dict, auditor) -> CheckResult:
        empty = auditor.system_info.get("empty_password_users", [])
        users = auditor.system_info.get("users", [])
        issues = []
        if empty:
            issues.append(f"Accounts with empty passwords (possible shared/anonymous): {empty}")
        if issues:
            return self._make_result(control, CheckStatus.FAIL, "; ".join(issues))
        return self._make_result(control, CheckStatus.PASS,
                                 f"Unique user IDs appear to be assigned ({len(users)} accounts).")

    def _check_audit_controls(self, control: Dict, auditor) -> CheckResult:
        logging_info = auditor.system_info.get("logging", {})
        auditd = logging_info.get("auditd_installed", False)
        rsyslog = logging_info.get("rsyslog_installed", False)
        if auditd or rsyslog:
            return self._make_result(control, CheckStatus.PASS,
                                     "Audit logging infrastructure is present.")
        return self._make_result(control, CheckStatus.FAIL,
                                 "No audit logging detected. HIPAA requires audit controls for ePHI systems.")

    def _check_integrity_controls(self, control: Dict, auditor) -> CheckResult:
        security_tools = auditor.system_info.get("security_tools", {})
        aide = security_tools.get("aide", False)
        tripwire = security_tools.get("tripwire", False)
        if aide or tripwire:
            tools = [t for t, v in [("aide", aide), ("tripwire", tripwire)] if v]
            return self._make_result(control, CheckStatus.PASS,
                                     f"File integrity monitoring tools found: {tools}")
        return self._make_result(control, CheckStatus.FAIL,
                                 "No file integrity monitoring tool detected (AIDE, Tripwire). "
                                 "HIPAA requires mechanisms to protect ePHI from improper alteration.")

    def _check_entity_authentication(self, control: Dict, auditor) -> CheckResult:
        login_defs = auditor.system_info.get("login_defs", {})
        pam = auditor.system_info.get("pam_config", {})
        issues = []
        min_len = login_defs.get("PASS_MIN_LEN", "0")
        try:
            if int(min_len) < 8:
                issues.append(f"PASS_MIN_LEN={min_len} (HIPAA recommends ≥8, best practice ≥12)")
        except ValueError:
            pass
        if not pam.get("faillock_configured") and not pam.get("tally_configured"):
            issues.append("No account lockout policy configured")
        if issues:
            return self._make_result(control, CheckStatus.FAIL, "; ".join(issues))
        return self._make_result(control, CheckStatus.PASS,
                                 "Authentication controls meet HIPAA requirements.")

    def _check_transmission_security_hipaa(self, control: Dict, auditor) -> CheckResult:
        ssh = auditor.system_info.get("ssh_config", {})
        network = auditor.system_info.get("network", {})
        issues = []
        if ssh.get("Protocol", "2") == "1":
            issues.append("SSH Protocol 1 enabled — insecure transmission")
        if ssh.get("PermitEmptyPasswords", "no").lower() == "yes":
            issues.append("SSH PermitEmptyPasswords enabled")
        if not network.get("firewall_active", False):
            issues.append("No firewall active — ePHI transmissions may be unprotected")
        if issues:
            return self._make_result(control, CheckStatus.FAIL, "; ".join(issues))
        return self._make_result(control, CheckStatus.PASS,
                                 "Basic transmission security controls are in place.")

    def _check_encryption(self, control: Dict, auditor) -> CheckResult:
        security_tools = auditor.system_info.get("security_tools", {})
        luks = security_tools.get("luks", False)
        # Check for encrypted filesystem indicators
        out = ""
        try:
            import subprocess
            result = subprocess.run(["lsblk", "-o", "NAME,TYPE,FSTYPE"],
                                    capture_output=True, text=True, timeout=5)
            out = result.stdout
            luks = "crypto_LUKS" in out or luks
        except Exception:
            pass

        if luks:
            return self._make_result(control, CheckStatus.PASS,
                                     "LUKS disk encryption detected.")
        return self._make_result(control, CheckStatus.FAIL,
                                 "No disk encryption detected. HIPAA recommends encrypting ePHI at rest. "
                                 "Consider LUKS or filesystem-level encryption.")
