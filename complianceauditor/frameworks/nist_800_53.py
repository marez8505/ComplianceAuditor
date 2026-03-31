"""
NIST 800-53 Rev 5 compliance framework implementation.

Maps control families (AC, AU, CM, IA, SC, SI) to actual system checks.
Controls are filtered by baseline (Low, Moderate, High) when applicable.
"""

from datetime import datetime
from typing import Any, Dict, List, Optional

from .base_framework import (
    AuditResult,
    BaseFramework,
    CheckResult,
    CheckStatus,
)


class NIST80053Framework(BaseFramework):
    """NIST 800-53 Rev 5 compliance framework."""

    FRAMEWORK_ID = "nist"
    FRAMEWORK_NAME = "NIST 800-53 Rev 5"
    FRAMEWORK_VERSION = "5.1"
    DESCRIPTION = (
        "NIST Special Publication 800-53 provides a catalog of security and privacy "
        "controls for federal information systems. Rev 5 adds privacy controls and "
        "updated supply chain risk management guidance."
    )

    # Maps check_id values in JSON to handler methods
    _CHECK_MAP: Dict[str, str] = {
        "check_account_management": "_check_account_management",
        "check_access_enforcement": "_check_access_enforcement",
        "check_least_privilege": "_check_least_privilege",
        "check_login_attempts": "_check_login_attempts",
        "check_remote_access": "_check_remote_access",
        "check_event_logging": "_check_event_logging",
        "check_audit_content": "_check_audit_content",
        "check_audit_review": "_check_audit_review",
        "check_timestamps": "_check_timestamps",
        "check_audit_generation": "_check_audit_generation",
        "check_baseline_config": "_check_baseline_config",
        "check_config_settings": "_check_config_settings",
        "check_least_functionality": "_check_least_functionality",
        "check_inventory": "_check_inventory",
        "check_user_authentication": "_check_user_authentication",
        "check_password_policy": "_check_password_policy",
        "check_nonorg_authentication": "_check_nonorg_authentication",
        "check_boundary_protection": "_check_boundary_protection",
        "check_transmission_security": "_check_transmission_security",
        "check_key_management": "_check_key_management",
        "check_crypto_protection": "_check_crypto_protection",
        "check_patch_management": "_check_patch_management",
        "check_malware_protection": "_check_malware_protection",
        "check_system_monitoring": "_check_system_monitoring",
        "check_security_alerts": "_check_security_alerts",
    }

    def load_controls(self) -> None:
        data = self._load_json("nist_controls.json")
        self.controls = data.get("controls", [])
        self.families = data.get("families", {})

    def get_framework_info(self) -> Dict[str, Any]:
        return {
            "id": self.FRAMEWORK_ID,
            "name": self.FRAMEWORK_NAME,
            "version": self.FRAMEWORK_VERSION,
            "description": self.DESCRIPTION,
            "control_count": len(self.controls),
            "families": self.families,
        }

    def run_audit(self, auditor=None) -> AuditResult:
        start_time = datetime.utcnow().isoformat() + "Z"

        # Lazy import to avoid circular dependencies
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
            # Filter by baseline if not 'All'
            if self.baseline != "All":
                baselines = control.get("baseline", [])
                if baselines and self.baseline not in baselines:
                    check = self._make_result(
                        control,
                        CheckStatus.NOT_APPLICABLE,
                        f"Not required for {self.baseline} baseline",
                    )
                    result.checks.append(check)
                    continue

            check_id = control.get("check_id", "")
            method_name = self._CHECK_MAP.get(check_id)

            if method_name and hasattr(self, method_name):
                try:
                    check = getattr(self, method_name)(control, auditor)
                except Exception as exc:
                    check = self._make_result(
                        control,
                        CheckStatus.ERROR,
                        f"Check failed with error: {exc}",
                    )
            else:
                check = self._make_result(
                    control,
                    CheckStatus.MANUAL,
                    "This control requires manual review — no automated check available.",
                )

            result.checks.append(check)

        result.end_time = datetime.utcnow().isoformat() + "Z"
        return result

    # ------------------------------------------------------------------ #
    #  AC — Access Control                                                 #
    # ------------------------------------------------------------------ #

    def _check_account_management(self, control: Dict, auditor) -> CheckResult:
        """AC-2: Check for basic account management indicators."""
        users = auditor.system_info.get("users", [])
        uid_zero = [u for u in users if u.get("uid") == 0 and u.get("name") != "root"]
        inactive_shells = [u for u in users if u.get("shell") not in
                           ("/bin/bash", "/bin/sh", "/bin/zsh", "/usr/bin/bash",
                            "/usr/bin/zsh", "/sbin/nologin", "/bin/false",
                            "/usr/sbin/nologin")]

        issues = []
        if uid_zero:
            issues.append(f"Non-root UID 0 accounts found: {[u['name'] for u in uid_zero]}")

        status = CheckStatus.PASS if not issues else CheckStatus.FAIL
        details = "; ".join(issues) if issues else (
            f"Account management checks passed. {len(users)} user accounts found."
        )
        return self._make_result(control, status, details,
                                 evidence={"user_count": len(users), "uid_zero_nonroot": [u["name"] for u in uid_zero]})

    def _check_access_enforcement(self, control: Dict, auditor) -> CheckResult:
        """AC-3: Check file permission enforcement on critical files."""
        perms = auditor.system_info.get("file_permissions", {})
        issues = []
        for fpath, info in perms.items():
            if info.get("world_writable"):
                issues.append(f"{fpath} is world-writable")

        status = CheckStatus.PASS if not issues else CheckStatus.FAIL
        details = "; ".join(issues) if issues else "File access enforcement checks passed."
        return self._make_result(control, status, details, evidence={"checked_files": list(perms.keys())})

    def _check_least_privilege(self, control: Dict, auditor) -> CheckResult:
        """AC-6: Check for UID 0 non-root accounts and sudo configuration."""
        users = auditor.system_info.get("users", [])
        uid_zero = [u["name"] for u in users if u.get("uid") == 0 and u["name"] != "root"]
        sudo_info = auditor.system_info.get("sudo_config", {})

        issues = []
        if uid_zero:
            issues.append(f"Non-root UID 0 accounts: {uid_zero}")
        if sudo_info.get("nopasswd_users"):
            issues.append(f"NOPASSWD sudo users: {sudo_info['nopasswd_users']}")

        status = CheckStatus.PASS if not issues else CheckStatus.FAIL
        details = "; ".join(issues) if issues else "Least privilege checks passed."
        return self._make_result(control, status, details,
                                 evidence={"uid_zero": uid_zero, "sudo": sudo_info})

    def _check_login_attempts(self, control: Dict, auditor) -> CheckResult:
        """AC-7: Check account lockout policy configuration."""
        pam = auditor.system_info.get("pam_config", {})
        has_faillock = pam.get("faillock_configured", False)
        has_tally = pam.get("tally_configured", False)

        if has_faillock or has_tally:
            status = CheckStatus.PASS
            details = "Account lockout policy configured via PAM."
        else:
            status = CheckStatus.FAIL
            details = "No account lockout policy found (pam_faillock or pam_tally2 not configured)."

        return self._make_result(control, status, details, evidence={"pam": pam})

    def _check_remote_access(self, control: Dict, auditor) -> CheckResult:
        """AC-17: Check SSH configuration for remote access controls."""
        ssh = auditor.system_info.get("ssh_config", {})
        issues = []

        if ssh.get("PermitRootLogin", "yes").lower() not in ("no", "prohibit-password", "forced-commands-only"):
            issues.append("PermitRootLogin is not disabled")
        if ssh.get("PermitEmptyPasswords", "yes").lower() == "yes":
            issues.append("PermitEmptyPasswords is enabled")

        status = CheckStatus.PASS if not issues else CheckStatus.FAIL
        details = "; ".join(issues) if issues else "Remote access (SSH) configuration is compliant."
        return self._make_result(control, status, details, evidence={"ssh_config": ssh})

    # ------------------------------------------------------------------ #
    #  AU — Audit & Accountability                                         #
    # ------------------------------------------------------------------ #

    def _check_event_logging(self, control: Dict, auditor) -> CheckResult:
        """AU-2: Check that audit logging infrastructure is present."""
        logging_info = auditor.system_info.get("logging", {})
        auditd = logging_info.get("auditd_installed", False)
        rsyslog = logging_info.get("rsyslog_installed", False)

        if auditd and rsyslog:
            status = CheckStatus.PASS
            details = "auditd and rsyslog are installed and available."
        elif auditd or rsyslog:
            status = CheckStatus.FAIL
            missing = "rsyslog" if auditd else "auditd"
            details = f"Partial logging coverage — {missing} not found."
        else:
            status = CheckStatus.FAIL
            details = "Neither auditd nor rsyslog found."

        return self._make_result(control, status, details, evidence={"logging": logging_info})

    def _check_audit_content(self, control: Dict, auditor) -> CheckResult:
        """AU-3: Check audit record content configuration."""
        logging_info = auditor.system_info.get("logging", {})
        audit_rules = logging_info.get("audit_rules", [])

        if audit_rules:
            status = CheckStatus.PASS
            details = f"Audit rules configured: {len(audit_rules)} rules found."
        else:
            status = CheckStatus.FAIL
            details = "No audit rules configured or auditd not available."

        return self._make_result(control, status, details, evidence={"rule_count": len(audit_rules)})

    def _check_audit_review(self, control: Dict, auditor) -> CheckResult:
        """AU-6: Manual review check — always requires human verification."""
        return self._make_result(
            control, CheckStatus.MANUAL,
            "Log review procedures require manual verification. "
            "Check that logs are reviewed regularly and anomalies investigated.",
        )

    def _check_timestamps(self, control: Dict, auditor) -> CheckResult:
        """AU-8: Check NTP/time synchronization."""
        time_info = auditor.system_info.get("time_sync", {})
        ntp_running = time_info.get("ntp_running", False)
        chrony_running = time_info.get("chrony_running", False)

        if ntp_running or chrony_running:
            status = CheckStatus.PASS
            details = "Time synchronization service is running."
        else:
            status = CheckStatus.FAIL
            details = "No time synchronization service (NTP/chrony) detected."

        return self._make_result(control, status, details, evidence={"time_sync": time_info})

    def _check_audit_generation(self, control: Dict, auditor) -> CheckResult:
        """AU-12: Check auditd is installed and enabled."""
        logging_info = auditor.system_info.get("logging", {})
        auditd = logging_info.get("auditd_installed", False)
        auditd_running = logging_info.get("auditd_running", False)

        if auditd and auditd_running:
            status = CheckStatus.PASS
            details = "auditd is installed and running."
        elif auditd:
            status = CheckStatus.FAIL
            details = "auditd is installed but not running."
        else:
            status = CheckStatus.FAIL
            details = "auditd is not installed."

        return self._make_result(control, status, details, evidence={"auditd": logging_info})

    # ------------------------------------------------------------------ #
    #  CM — Configuration Management                                       #
    # ------------------------------------------------------------------ #

    def _check_baseline_config(self, control: Dict, auditor) -> CheckResult:
        return self._make_result(
            control, CheckStatus.MANUAL,
            "Baseline configuration documentation requires manual verification. "
            "Confirm configuration management tools are in use (Ansible, Chef, Puppet).",
        )

    def _check_config_settings(self, control: Dict, auditor) -> CheckResult:
        """CM-6: Check sysctl configuration settings."""
        sysctl = auditor.system_info.get("sysctl", {})
        issues = []
        expected = {
            "net.ipv4.ip_forward": "0",
            "net.ipv4.conf.all.send_redirects": "0",
            "net.ipv4.conf.all.accept_redirects": "0",
            "net.ipv4.tcp_syncookies": "1",
        }
        for key, expected_val in expected.items():
            actual = sysctl.get(key)
            if actual is not None and str(actual) != expected_val:
                issues.append(f"{key}={actual} (expected {expected_val})")

        status = CheckStatus.PASS if not issues else CheckStatus.FAIL
        details = "; ".join(issues) if issues else "sysctl configuration settings are compliant."
        return self._make_result(control, status, details, evidence={"sysctl": sysctl})

    def _check_least_functionality(self, control: Dict, auditor) -> CheckResult:
        """CM-7: Check for unnecessary services."""
        services = auditor.system_info.get("services", {})
        unnecessary = ["telnet", "rsh", "rlogin", "rexec", "ftp", "tftp", "xinetd"]
        running_bad = [s for s in unnecessary if services.get(s, {}).get("active")]

        status = CheckStatus.PASS if not running_bad else CheckStatus.FAIL
        details = (f"Unnecessary services running: {running_bad}" if running_bad
                   else "No unnecessary services detected.")
        return self._make_result(control, status, details, evidence={"checked_services": unnecessary})

    def _check_inventory(self, control: Dict, auditor) -> CheckResult:
        return self._make_result(
            control, CheckStatus.MANUAL,
            "System component inventory requires manual verification. "
            "Confirm an up-to-date hardware and software inventory is maintained.",
        )

    # ------------------------------------------------------------------ #
    #  IA — Identification & Authentication                                #
    # ------------------------------------------------------------------ #

    def _check_user_authentication(self, control: Dict, auditor) -> CheckResult:
        """IA-2: Check for unique user accounts."""
        users = auditor.system_info.get("users", [])
        empty_pw = auditor.system_info.get("empty_password_users", [])

        issues = []
        if empty_pw:
            issues.append(f"Accounts with empty passwords: {empty_pw}")

        status = CheckStatus.PASS if not issues else CheckStatus.FAIL
        details = "; ".join(issues) if issues else "User authentication checks passed."
        return self._make_result(control, status, details,
                                 evidence={"total_users": len(users)})

    def _check_password_policy(self, control: Dict, auditor) -> CheckResult:
        """IA-5: Check /etc/login.defs password policy."""
        login_defs = auditor.system_info.get("login_defs", {})
        issues = []

        max_days = login_defs.get("PASS_MAX_DAYS")
        min_days = login_defs.get("PASS_MIN_DAYS")
        min_len = login_defs.get("PASS_MIN_LEN")
        warn_age = login_defs.get("PASS_WARN_AGE")

        if max_days is not None and int(max_days) > 365:
            issues.append(f"PASS_MAX_DAYS={max_days} (should be ≤365)")
        if min_len is not None and int(min_len) < 8:
            issues.append(f"PASS_MIN_LEN={min_len} (should be ≥8, recommend ≥14)")
        if warn_age is not None and int(warn_age) < 7:
            issues.append(f"PASS_WARN_AGE={warn_age} (should be ≥7)")

        status = CheckStatus.PASS if not issues else CheckStatus.FAIL
        details = "; ".join(issues) if issues else "Password policy settings are compliant."
        return self._make_result(control, status, details, evidence={"login_defs": login_defs})

    def _check_nonorg_authentication(self, control: Dict, auditor) -> CheckResult:
        return self._make_result(
            control, CheckStatus.MANUAL,
            "Non-organizational user authentication requires manual review. "
            "Verify external access uses the same authentication standards.",
        )

    # ------------------------------------------------------------------ #
    #  SC — System & Communications Protection                             #
    # ------------------------------------------------------------------ #

    def _check_boundary_protection(self, control: Dict, auditor) -> CheckResult:
        """SC-7: Check firewall / iptables configuration."""
        network = auditor.system_info.get("network", {})
        firewall_active = network.get("firewall_active", False)

        status = CheckStatus.PASS if firewall_active else CheckStatus.FAIL
        details = ("Host-based firewall is active." if firewall_active
                   else "No active host-based firewall detected (iptables/nftables/ufw).")
        return self._make_result(control, status, details, evidence={"network": network})

    def _check_transmission_security(self, control: Dict, auditor) -> CheckResult:
        """SC-8: Check SSH protocol version and cipher configuration."""
        ssh = auditor.system_info.get("ssh_config", {})
        issues = []

        protocol = ssh.get("Protocol", "2")
        if str(protocol) == "1":
            issues.append("SSH Protocol 1 enabled (must use Protocol 2)")

        weak_ciphers = ["arcfour", "3des-cbc", "blowfish-cbc", "cast128-cbc", "aes128-cbc"]
        configured_ciphers = ssh.get("Ciphers", "")
        if configured_ciphers:
            for wc in weak_ciphers:
                if wc in configured_ciphers:
                    issues.append(f"Weak SSH cipher configured: {wc}")

        status = CheckStatus.PASS if not issues else CheckStatus.FAIL
        details = "; ".join(issues) if issues else "Transmission security checks passed."
        return self._make_result(control, status, details, evidence={"ssh_config": ssh})

    def _check_key_management(self, control: Dict, auditor) -> CheckResult:
        return self._make_result(
            control, CheckStatus.MANUAL,
            "Cryptographic key management requires manual review. "
            "Verify key rotation schedules, key lengths, and HSM usage.",
        )

    def _check_crypto_protection(self, control: Dict, auditor) -> CheckResult:
        """SC-13: Check SSH cipher strength."""
        ssh = auditor.system_info.get("ssh_config", {})
        issues = []
        weak_ciphers = ["arcfour", "3des-cbc", "blowfish-cbc"]
        ciphers = ssh.get("Ciphers", "")
        for wc in weak_ciphers:
            if wc in ciphers:
                issues.append(f"Weak cipher in SSH config: {wc}")

        status = CheckStatus.PASS if not issues else CheckStatus.FAIL
        details = "; ".join(issues) if issues else "Cryptographic protection checks passed."
        return self._make_result(control, status, details)

    # ------------------------------------------------------------------ #
    #  SI — System & Information Integrity                                 #
    # ------------------------------------------------------------------ #

    def _check_patch_management(self, control: Dict, auditor) -> CheckResult:
        """SI-2: Check for pending security updates."""
        updates = auditor.system_info.get("pending_updates", {})
        security_updates = updates.get("security_count", 0)
        total_updates = updates.get("total_count", 0)

        if security_updates == 0:
            status = CheckStatus.PASS
            details = "No pending security updates detected."
        else:
            status = CheckStatus.FAIL
            details = f"{security_updates} security updates pending (total: {total_updates})."

        return self._make_result(control, status, details,
                                 evidence={"pending_updates": updates})

    def _check_malware_protection(self, control: Dict, auditor) -> CheckResult:
        """SI-3: Check for anti-malware tools."""
        security_tools = auditor.system_info.get("security_tools", {})
        clamav = security_tools.get("clamav", False)
        aide = security_tools.get("aide", False)
        rkhunter = security_tools.get("rkhunter", False)

        if clamav or aide or rkhunter:
            tools = [t for t, v in [("clamav", clamav), ("aide", aide), ("rkhunter", rkhunter)] if v]
            status = CheckStatus.PASS
            details = f"Security tools found: {', '.join(tools)}"
        else:
            status = CheckStatus.FAIL
            details = "No anti-malware or integrity tools found (ClamAV, AIDE, rkhunter)."

        return self._make_result(control, status, details, evidence={"security_tools": security_tools})

    def _check_system_monitoring(self, control: Dict, auditor) -> CheckResult:
        """SI-4: Check for monitoring tools."""
        logging_info = auditor.system_info.get("logging", {})
        security_tools = auditor.system_info.get("security_tools", {})
        auditd = logging_info.get("auditd_installed", False)
        ossec = security_tools.get("ossec", False)

        if auditd or ossec:
            status = CheckStatus.PASS
            details = "System monitoring infrastructure detected."
        else:
            status = CheckStatus.FAIL
            details = "No system monitoring detected (auditd, OSSEC/HIDS)."

        return self._make_result(control, status, details)

    def _check_security_alerts(self, control: Dict, auditor) -> CheckResult:
        return self._make_result(
            control, CheckStatus.MANUAL,
            "Security alert subscriptions require manual verification. "
            "Confirm subscriptions to US-CERT, vendor bulletins, and CVE feeds.",
        )
