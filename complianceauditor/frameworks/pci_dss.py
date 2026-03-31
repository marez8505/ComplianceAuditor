"""
PCI-DSS 4.0 compliance framework implementation.

Maps PCI-DSS requirements to system checks. Many requirements are
policy/process controls that require manual verification; technical
controls are checked against actual system configuration.
"""

from datetime import datetime
from typing import Any, Dict

from .base_framework import (
    AuditResult,
    BaseFramework,
    CheckResult,
    CheckStatus,
)


class PCIDSSFramework(BaseFramework):
    """PCI-DSS 4.0 compliance framework."""

    FRAMEWORK_ID = "pci"
    FRAMEWORK_NAME = "PCI-DSS 4.0"
    FRAMEWORK_VERSION = "4.0"
    DESCRIPTION = (
        "Payment Card Industry Data Security Standard (PCI-DSS) v4.0 applies to "
        "any organization that processes, stores, or transmits credit card data. "
        "It comprises 12 requirement areas covering network security, encryption, "
        "access control, monitoring, and security policy."
    )

    _TECHNICAL_CHECKS = {
        "check_firewall_config": "_check_firewall_config",
        "check_default_credentials": "_check_default_credentials",
        "check_system_hardening": "_check_system_hardening",
        "check_transmission_encryption": "_check_transmission_encryption",
        "check_audit_logging": "_check_audit_logging",
        "check_strong_authentication": "_check_strong_authentication",
        "check_unique_ids": "_check_unique_ids",
    }

    _MANUAL_CHECKS = {
        "check_network_security_controls", "check_cde_access",
        "check_data_storage", "check_pan_protection", "check_pan_messaging",
        "check_antimalware", "check_antimalware_active",
        "check_secure_development", "check_vuln_management", "check_vuln_scanning",
        "check_need_to_know", "check_access_assignment",
        "check_service_accounts", "check_physical_access",
        "check_log_retention", "check_security_testing",
        "check_security_policy", "check_security_awareness",
        "check_incident_response",
    }

    def load_controls(self) -> None:
        data = self._load_json("pci_requirements.json")
        self.controls = data.get("requirements", [])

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
                check = self._make_result(
                    control, CheckStatus.MANUAL,
                    "This PCI-DSS requirement requires manual review by a Qualified Security Assessor (QSA).",
                )
            else:
                check = self._make_result(
                    control, CheckStatus.MANUAL,
                    "Manual verification required.",
                )

            result.checks.append(check)

        result.end_time = datetime.utcnow().isoformat() + "Z"
        return result

    def _check_firewall_config(self, control: Dict, auditor) -> CheckResult:
        network = auditor.system_info.get("network", {})
        fw = network.get("firewall_active", False)
        if fw:
            return self._make_result(control, CheckStatus.PASS,
                                     "Host-based firewall detected and active.")
        return self._make_result(control, CheckStatus.FAIL,
                                 "No active firewall detected. Enable iptables, nftables, or ufw.")

    def _check_default_credentials(self, control: Dict, auditor) -> CheckResult:
        """Check that root login is restricted (indicator of default credential changes)."""
        ssh = auditor.system_info.get("ssh_config", {})
        users = auditor.system_info.get("users", [])
        issues = []
        if ssh.get("PermitRootLogin", "yes").lower() == "yes":
            issues.append("Root SSH login permitted")
        empty = auditor.system_info.get("empty_password_users", [])
        if empty:
            issues.append(f"Accounts with empty passwords: {empty}")
        if issues:
            return self._make_result(control, CheckStatus.FAIL, "; ".join(issues))
        return self._make_result(control, CheckStatus.PASS,
                                 "No default credential issues detected.")

    def _check_system_hardening(self, control: Dict, auditor) -> CheckResult:
        services = auditor.system_info.get("services", {})
        bad = ["telnet", "rsh", "rlogin", "ftp", "tftp"]
        running = [s for s in bad if services.get(s, {}).get("active")]
        if running:
            return self._make_result(control, CheckStatus.FAIL,
                                     f"Insecure services active: {running}")
        return self._make_result(control, CheckStatus.PASS,
                                 "No insecure services detected.")

    def _check_transmission_encryption(self, control: Dict, auditor) -> CheckResult:
        ssh = auditor.system_info.get("ssh_config", {})
        protocol = ssh.get("Protocol", "2")
        if str(protocol) == "1":
            return self._make_result(control, CheckStatus.FAIL,
                                     "SSH Protocol 1 enabled — insecure transmission possible.")
        return self._make_result(control, CheckStatus.PASS,
                                 "SSH uses Protocol 2. Verify TLS 1.2+ on all web services.")

    def _check_audit_logging(self, control: Dict, auditor) -> CheckResult:
        logging_info = auditor.system_info.get("logging", {})
        auditd = logging_info.get("auditd_installed", False)
        rsyslog = logging_info.get("rsyslog_installed", False)
        if auditd and rsyslog:
            return self._make_result(control, CheckStatus.PASS,
                                     "auditd and rsyslog provide audit logging.")
        missing = [t for t, v in [("auditd", auditd), ("rsyslog", rsyslog)] if not v]
        return self._make_result(control, CheckStatus.FAIL,
                                 f"Missing logging components: {missing}")

    def _check_strong_authentication(self, control: Dict, auditor) -> CheckResult:
        login_defs = auditor.system_info.get("login_defs", {})
        issues = []
        max_days = login_defs.get("PASS_MAX_DAYS", "99999")
        try:
            if int(max_days) > 90:
                issues.append(f"PASS_MAX_DAYS={max_days} (PCI requires ≤90)")
        except ValueError:
            pass
        min_len = login_defs.get("PASS_MIN_LEN", "0")
        try:
            if int(min_len) < 12:
                issues.append(f"PASS_MIN_LEN={min_len} (PCI requires ≥12)")
        except ValueError:
            pass
        if issues:
            return self._make_result(control, CheckStatus.FAIL, "; ".join(issues))
        return self._make_result(control, CheckStatus.PASS,
                                 "Password policy meets PCI-DSS requirements.")

    def _check_unique_ids(self, control: Dict, auditor) -> CheckResult:
        empty = auditor.system_info.get("empty_password_users", [])
        uid_zero = [u["name"] for u in auditor.system_info.get("users", [])
                    if u.get("uid") == 0 and u["name"] != "root"]
        issues = []
        if empty:
            issues.append(f"Empty password accounts: {empty}")
        if uid_zero:
            issues.append(f"Non-root UID 0 accounts: {uid_zero}")
        if issues:
            return self._make_result(control, CheckStatus.FAIL, "; ".join(issues))
        return self._make_result(control, CheckStatus.PASS,
                                 "User identification checks passed.")
