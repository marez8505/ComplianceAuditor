"""
CIS Benchmarks for Linux compliance framework implementation.

Runs actual system checks against the live Linux environment.
Checks cover filesystem configuration, SSH, PAM, user accounts, 
network parameters, and logging.
"""

import os
import re
import subprocess
from datetime import datetime
from typing import Any, Dict, List, Optional

from .base_framework import (
    AuditResult,
    BaseFramework,
    CheckResult,
    CheckStatus,
)


class CISLinuxFramework(BaseFramework):
    """CIS Benchmarks for Linux compliance framework."""

    FRAMEWORK_ID = "cis-linux"
    FRAMEWORK_NAME = "CIS Benchmarks for Linux"
    FRAMEWORK_VERSION = "2.0"
    DESCRIPTION = (
        "CIS Benchmarks provide prescriptive configuration recommendations for "
        "Linux systems. This implementation covers Level 1 and Level 2 controls "
        "across filesystem, network, SSH, PAM, user management, and logging domains."
    )

    _CHECK_MAP: Dict[str, str] = {
        "check_cramfs_disabled": "_check_cramfs_disabled",
        "check_freevxfs_disabled": "_check_freevxfs_disabled",
        "check_tmp_mount_options": "_check_tmp_mount_options",
        "check_var_tmp_mount": "_check_var_tmp_mount",
        "check_repo_config": "_check_repo_config",
        "check_xinetd_not_installed": "_check_xinetd_not_installed",
        "check_openbsd_inetd_not_installed": "_check_openbsd_inetd_not_installed",
        "check_time_sync": "_check_time_sync",
        "check_xwindow_not_installed": "_check_xwindow_not_installed",
        "check_cups_not_installed": "_check_cups_not_installed",
        "check_ip_forwarding": "_check_ip_forwarding",
        "check_packet_redirects": "_check_packet_redirects",
        "check_source_routing": "_check_source_routing",
        "check_icmp_redirects": "_check_icmp_redirects",
        "check_tcp_syncookies": "_check_tcp_syncookies",
        "check_auditd_installed": "_check_auditd_installed",
        "check_auditd_enabled": "_check_auditd_enabled",
        "check_rsyslog_installed": "_check_rsyslog_installed",
        "check_rsyslog_enabled": "_check_rsyslog_enabled",
        "check_cron_enabled": "_check_cron_enabled",
        "check_crontab_permissions": "_check_crontab_permissions",
        "check_sshd_config_permissions": "_check_sshd_config_permissions",
        "check_ssh_access_limited": "_check_ssh_access_limited",
        "check_ssh_loglevel": "_check_ssh_loglevel",
        "check_ssh_x11_forwarding": "_check_ssh_x11_forwarding",
        "check_ssh_maxauthtries": "_check_ssh_maxauthtries",
        "check_ssh_ignore_rhosts": "_check_ssh_ignore_rhosts",
        "check_ssh_hostbased_auth": "_check_ssh_hostbased_auth",
        "check_ssh_root_login": "_check_ssh_root_login",
        "check_ssh_empty_passwords": "_check_ssh_empty_passwords",
        "check_ssh_protocol": "_check_ssh_protocol",
        "check_ssh_ciphers": "_check_ssh_ciphers",
        "check_password_creation": "_check_password_creation",
        "check_pass_max_days": "_check_pass_max_days",
        "check_pass_min_days": "_check_pass_min_days",
        "check_pass_warn_age": "_check_pass_warn_age",
        "check_inactive_password_lock": "_check_inactive_password_lock",
        "check_passwd_permissions": "_check_passwd_permissions",
        "check_shadow_permissions": "_check_shadow_permissions",
        "check_group_permissions": "_check_group_permissions",
        "check_gshadow_permissions": "_check_gshadow_permissions",
        "check_shadow_passwords": "_check_shadow_passwords",
        "check_no_empty_passwords": "_check_no_empty_passwords",
        "check_uid_zero": "_check_uid_zero",
    }

    def load_controls(self) -> None:
        data = self._load_json("cis_benchmarks.json")
        self.controls = data.get("checks", [])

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
            # Filter by level if baseline is set
            if self.baseline == "Level 2":
                pass  # Include all
            elif self.baseline == "Level 1":
                if control.get("level", 1) > 1:
                    result.checks.append(self._make_result(
                        control, CheckStatus.NOT_APPLICABLE,
                        "Level 2 check — not applicable for Level 1 baseline",
                    ))
                    continue

            check_id = control.get("check_id", "")
            method_name = self._CHECK_MAP.get(check_id)

            if method_name and hasattr(self, method_name):
                try:
                    check = getattr(self, method_name)(control, auditor)
                except Exception as exc:
                    check = self._make_result(
                        control, CheckStatus.ERROR,
                        f"Check error: {exc}",
                    )
            else:
                check = self._make_result(
                    control, CheckStatus.MANUAL,
                    "Manual verification required.",
                )

            result.checks.append(check)

        result.end_time = datetime.utcnow().isoformat() + "Z"
        return result

    # ------------------------------------------------------------------ #
    # Helper: run shell command safely                                     #
    # ------------------------------------------------------------------ #
    @staticmethod
    def _run(cmd: List[str], default: str = "") -> str:
        try:
            out = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
            return out.stdout.strip()
        except Exception:
            return default

    @staticmethod
    def _file_permissions(path: str) -> Optional[int]:
        """Return octal permissions of a file, or None if not accessible."""
        try:
            return oct(os.stat(path).st_mode)[-3:]
        except Exception:
            return None

    @staticmethod
    def _file_owner(path: str) -> Optional[int]:
        try:
            return os.stat(path).st_uid
        except Exception:
            return None

    # ------------------------------------------------------------------ #
    # 1.x Filesystem                                                       #
    # ------------------------------------------------------------------ #

    def _check_cramfs_disabled(self, control: Dict, auditor) -> CheckResult:
        out = self._run(["modprobe", "-n", "-v", "cramfs"])
        loaded = self._run(["lsmod"])
        if "install /bin/true" in out or "cramfs" not in loaded:
            return self._make_result(control, CheckStatus.PASS, "cramfs module is disabled.")
        return self._make_result(control, CheckStatus.FAIL, "cramfs module is loadable. Disable it in /etc/modprobe.d/.")

    def _check_freevxfs_disabled(self, control: Dict, auditor) -> CheckResult:
        out = self._run(["modprobe", "-n", "-v", "freevxfs"])
        loaded = self._run(["lsmod"])
        if "install /bin/true" in out or "freevxfs" not in loaded:
            return self._make_result(control, CheckStatus.PASS, "freevxfs module is disabled.")
        return self._make_result(control, CheckStatus.FAIL, "freevxfs module is loadable.")

    def _check_tmp_mount_options(self, control: Dict, auditor) -> CheckResult:
        mounts = self._run(["findmnt", "-n", "/tmp"])
        if not mounts:
            # Try reading /proc/mounts
            try:
                with open("/proc/mounts") as f:
                    mounts = " ".join(line for line in f if "/tmp" in line.split()[1])
            except Exception:
                mounts = ""
        issues = []
        for opt in ["nodev", "nosuid", "noexec"]:
            if opt not in mounts:
                issues.append(f"missing {opt}")
        if issues:
            return self._make_result(control, CheckStatus.FAIL,
                                     f"/tmp mount options: {'; '.join(issues)}", evidence={"mounts": mounts})
        return self._make_result(control, CheckStatus.PASS, "/tmp is mounted with nodev, nosuid, noexec.")

    def _check_var_tmp_mount(self, control: Dict, auditor) -> CheckResult:
        try:
            with open("/proc/mounts") as f:
                content = f.read()
        except Exception:
            content = ""
        var_tmp_line = [l for l in content.splitlines() if len(l.split()) > 1 and l.split()[1] == "/var/tmp"]
        if not var_tmp_line:
            return self._make_result(control, CheckStatus.FAIL, "/var/tmp has no dedicated mount entry.")
        opts = var_tmp_line[0]
        issues = [opt for opt in ["nodev", "nosuid", "noexec"] if opt not in opts]
        if issues:
            return self._make_result(control, CheckStatus.FAIL, f"/var/tmp missing mount options: {issues}")
        return self._make_result(control, CheckStatus.PASS, "/var/tmp has secure mount options.")

    def _check_repo_config(self, control: Dict, auditor) -> CheckResult:
        apt_sources = os.path.exists("/etc/apt/sources.list")
        yum_repos = os.path.isdir("/etc/yum.repos.d")
        dnf_repos = os.path.isdir("/etc/dnf/dnf.conf")
        if apt_sources or yum_repos or dnf_repos:
            return self._make_result(control, CheckStatus.PASS, "Package manager repository configured.")
        return self._make_result(control, CheckStatus.FAIL, "No package manager repository configuration found.")

    # ------------------------------------------------------------------ #
    # 2.x Services                                                         #
    # ------------------------------------------------------------------ #

    def _check_xinetd_not_installed(self, control: Dict, auditor) -> CheckResult:
        out = self._run(["dpkg", "-s", "xinetd"])
        if "Status: install" in out:
            return self._make_result(control, CheckStatus.FAIL, "xinetd is installed. Remove it.")
        return self._make_result(control, CheckStatus.PASS, "xinetd is not installed.")

    def _check_openbsd_inetd_not_installed(self, control: Dict, auditor) -> CheckResult:
        out = self._run(["dpkg", "-s", "openbsd-inetd"])
        if "Status: install" in out:
            return self._make_result(control, CheckStatus.FAIL, "openbsd-inetd is installed. Remove it.")
        return self._make_result(control, CheckStatus.PASS, "openbsd-inetd is not installed.")

    def _check_time_sync(self, control: Dict, auditor) -> CheckResult:
        chrony = self._run(["systemctl", "is-active", "chronyd"])
        ntp = self._run(["systemctl", "is-active", "ntp"])
        timesyncd = self._run(["systemctl", "is-active", "systemd-timesyncd"])
        if "active" in (chrony, ntp, timesyncd):
            return self._make_result(control, CheckStatus.PASS, "Time synchronization service is active.")
        # Check if binaries exist
        if os.path.exists("/usr/sbin/chronyd") or os.path.exists("/usr/sbin/ntpd"):
            return self._make_result(control, CheckStatus.FAIL, "Time sync binary found but service not running.")
        return self._make_result(control, CheckStatus.FAIL, "No time synchronization service detected.")

    def _check_xwindow_not_installed(self, control: Dict, auditor) -> CheckResult:
        out = self._run(["dpkg", "-l", "xserver-xorg"])
        if "ii" in out:
            return self._make_result(control, CheckStatus.FAIL, "X Window System (xserver-xorg) is installed.")
        return self._make_result(control, CheckStatus.PASS, "X Window System is not installed.")

    def _check_cups_not_installed(self, control: Dict, auditor) -> CheckResult:
        out = self._run(["dpkg", "-s", "cups"])
        if "Status: install" in out:
            return self._make_result(control, CheckStatus.FAIL, "CUPS is installed. Remove if not needed.")
        return self._make_result(control, CheckStatus.PASS, "CUPS is not installed.")

    # ------------------------------------------------------------------ #
    # 3.x Network                                                          #
    # ------------------------------------------------------------------ #

    def _check_sysctl(self, key: str, expected: str) -> Optional[str]:
        """Read a sysctl value. Returns actual value or None."""
        path = "/proc/sys/" + key.replace(".", "/")
        try:
            with open(path) as f:
                return f.read().strip()
        except Exception:
            return None

    def _check_ip_forwarding(self, control: Dict, auditor) -> CheckResult:
        val = self._check_sysctl("net.ipv4.ip_forward", "0")
        if val == "0":
            return self._make_result(control, CheckStatus.PASS, "IP forwarding is disabled (net.ipv4.ip_forward=0).")
        return self._make_result(control, CheckStatus.FAIL,
                                 f"IP forwarding is enabled (net.ipv4.ip_forward={val}). Disable it in /etc/sysctl.conf.")

    def _check_packet_redirects(self, control: Dict, auditor) -> CheckResult:
        val = self._check_sysctl("net.ipv4.conf.all.send_redirects", "0")
        if val == "0":
            return self._make_result(control, CheckStatus.PASS, "Packet redirect sending is disabled.")
        return self._make_result(control, CheckStatus.FAIL,
                                 f"net.ipv4.conf.all.send_redirects={val} (should be 0).")

    def _check_source_routing(self, control: Dict, auditor) -> CheckResult:
        v4 = self._check_sysctl("net.ipv4.conf.all.accept_source_route", "0")
        if v4 == "0":
            return self._make_result(control, CheckStatus.PASS, "Source-routed packets are not accepted.")
        return self._make_result(control, CheckStatus.FAIL,
                                 f"net.ipv4.conf.all.accept_source_route={v4} (should be 0).")

    def _check_icmp_redirects(self, control: Dict, auditor) -> CheckResult:
        val = self._check_sysctl("net.ipv4.conf.all.accept_redirects", "0")
        if val == "0":
            return self._make_result(control, CheckStatus.PASS, "ICMP redirects are not accepted.")
        return self._make_result(control, CheckStatus.FAIL,
                                 f"net.ipv4.conf.all.accept_redirects={val} (should be 0).")

    def _check_tcp_syncookies(self, control: Dict, auditor) -> CheckResult:
        val = self._check_sysctl("net.ipv4.tcp_syncookies", "1")
        if val == "1":
            return self._make_result(control, CheckStatus.PASS, "TCP SYN cookies are enabled.")
        return self._make_result(control, CheckStatus.FAIL,
                                 f"net.ipv4.tcp_syncookies={val} (should be 1).")

    # ------------------------------------------------------------------ #
    # 4.x Logging                                                          #
    # ------------------------------------------------------------------ #

    def _check_auditd_installed(self, control: Dict, auditor) -> CheckResult:
        which = self._run(["which", "auditd"])
        dpkg = self._run(["dpkg", "-s", "auditd"])
        if which or "Status: install" in dpkg:
            return self._make_result(control, CheckStatus.PASS, "auditd is installed.")
        return self._make_result(control, CheckStatus.FAIL, "auditd is not installed.")

    def _check_auditd_enabled(self, control: Dict, auditor) -> CheckResult:
        status = self._run(["systemctl", "is-active", "auditd"])
        if status == "active":
            return self._make_result(control, CheckStatus.PASS, "auditd service is active.")
        status2 = self._run(["service", "auditd", "status"])
        if "running" in status2.lower():
            return self._make_result(control, CheckStatus.PASS, "auditd is running.")
        return self._make_result(control, CheckStatus.FAIL, f"auditd is not running (status: {status}).")

    def _check_rsyslog_installed(self, control: Dict, auditor) -> CheckResult:
        which = self._run(["which", "rsyslogd"])
        dpkg = self._run(["dpkg", "-s", "rsyslog"])
        if which or "Status: install" in dpkg:
            return self._make_result(control, CheckStatus.PASS, "rsyslog is installed.")
        return self._make_result(control, CheckStatus.FAIL, "rsyslog is not installed.")

    def _check_rsyslog_enabled(self, control: Dict, auditor) -> CheckResult:
        status = self._run(["systemctl", "is-active", "rsyslog"])
        if status == "active":
            return self._make_result(control, CheckStatus.PASS, "rsyslog service is active.")
        # Check if process is running
        ps = self._run(["pgrep", "-x", "rsyslogd"])
        if ps:
            return self._make_result(control, CheckStatus.PASS, "rsyslogd process is running.")
        return self._make_result(control, CheckStatus.FAIL, "rsyslog is not running.")

    # ------------------------------------------------------------------ #
    # 5.1 Cron                                                             #
    # ------------------------------------------------------------------ #

    def _check_cron_enabled(self, control: Dict, auditor) -> CheckResult:
        for svc in ["cron", "crond"]:
            status = self._run(["systemctl", "is-active", svc])
            if status == "active":
                return self._make_result(control, CheckStatus.PASS, f"{svc} is active.")
        ps = self._run(["pgrep", "-x", "cron"])
        if ps:
            return self._make_result(control, CheckStatus.PASS, "cron process is running.")
        return self._make_result(control, CheckStatus.FAIL, "cron service is not active.")

    def _check_crontab_permissions(self, control: Dict, auditor) -> CheckResult:
        path = "/etc/crontab"
        if not os.path.exists(path):
            return self._make_result(control, CheckStatus.NOT_APPLICABLE, "/etc/crontab does not exist.")
        mode = self._file_permissions(path)
        uid = self._file_owner(path)
        issues = []
        if uid != 0:
            issues.append(f"/etc/crontab not owned by root (uid={uid})")
        if mode and mode not in ("600", "400"):
            issues.append(f"/etc/crontab permissions {mode} (should be 600 or 400)")
        if issues:
            return self._make_result(control, CheckStatus.FAIL, "; ".join(issues),
                                     evidence={"mode": mode, "uid": uid})
        return self._make_result(control, CheckStatus.PASS, f"/etc/crontab permissions OK (mode={mode}).")

    # ------------------------------------------------------------------ #
    # 5.2 SSH                                                              #
    # ------------------------------------------------------------------ #

    def _read_sshd_config(self) -> Dict[str, str]:
        """Parse /etc/ssh/sshd_config into a dict."""
        config = {}
        path = "/etc/ssh/sshd_config"
        try:
            with open(path) as f:
                for line in f:
                    line = line.strip()
                    if line.startswith("#") or not line:
                        continue
                    parts = line.split(None, 1)
                    if len(parts) == 2:
                        config[parts[0]] = parts[1]
        except Exception:
            pass
        return config

    def _check_sshd_config_permissions(self, control: Dict, auditor) -> CheckResult:
        path = "/etc/ssh/sshd_config"
        if not os.path.exists(path):
            return self._make_result(control, CheckStatus.NOT_APPLICABLE, "/etc/ssh/sshd_config not found.")
        mode = self._file_permissions(path)
        uid = self._file_owner(path)
        issues = []
        if uid != 0:
            issues.append(f"Owner is uid={uid}, should be root (0)")
        if mode and mode not in ("600", "400", "640"):
            issues.append(f"Permissions {mode} (should be 600 or 640)")
        if issues:
            return self._make_result(control, CheckStatus.FAIL, "; ".join(issues))
        return self._make_result(control, CheckStatus.PASS, f"/etc/ssh/sshd_config permissions OK (mode={mode}).")

    def _check_ssh_access_limited(self, control: Dict, auditor) -> CheckResult:
        cfg = self._read_sshd_config()
        has_limit = any(k in cfg for k in ["AllowUsers", "AllowGroups", "DenyUsers", "DenyGroups"])
        if has_limit:
            return self._make_result(control, CheckStatus.PASS, "SSH access is limited via AllowUsers/AllowGroups.")
        return self._make_result(control, CheckStatus.FAIL,
                                 "No AllowUsers/AllowGroups/DenyUsers/DenyGroups in sshd_config.")

    def _check_ssh_loglevel(self, control: Dict, auditor) -> CheckResult:
        cfg = self._read_sshd_config()
        level = cfg.get("LogLevel", "INFO")
        if level in ("VERBOSE", "INFO", "DEBUG"):
            return self._make_result(control, CheckStatus.PASS, f"SSH LogLevel is {level}.")
        return self._make_result(control, CheckStatus.FAIL, f"SSH LogLevel={level} (should be VERBOSE or INFO).")

    def _check_ssh_x11_forwarding(self, control: Dict, auditor) -> CheckResult:
        cfg = self._read_sshd_config()
        val = cfg.get("X11Forwarding", "yes").lower()
        if val == "no":
            return self._make_result(control, CheckStatus.PASS, "SSH X11 forwarding is disabled.")
        return self._make_result(control, CheckStatus.FAIL,
                                 f"X11Forwarding={val} in sshd_config (should be 'no').")

    def _check_ssh_maxauthtries(self, control: Dict, auditor) -> CheckResult:
        cfg = self._read_sshd_config()
        val = cfg.get("MaxAuthTries", "6")
        try:
            if int(val) <= 4:
                return self._make_result(control, CheckStatus.PASS, f"SSH MaxAuthTries={val} (≤4, compliant).")
        except ValueError:
            pass
        return self._make_result(control, CheckStatus.FAIL,
                                 f"SSH MaxAuthTries={val} (should be ≤4).")

    def _check_ssh_ignore_rhosts(self, control: Dict, auditor) -> CheckResult:
        cfg = self._read_sshd_config()
        val = cfg.get("IgnoreRhosts", "yes").lower()
        if val == "yes":
            return self._make_result(control, CheckStatus.PASS, "SSH IgnoreRhosts is enabled.")
        return self._make_result(control, CheckStatus.FAIL, f"IgnoreRhosts={val} (should be 'yes').")

    def _check_ssh_hostbased_auth(self, control: Dict, auditor) -> CheckResult:
        cfg = self._read_sshd_config()
        val = cfg.get("HostbasedAuthentication", "no").lower()
        if val == "no":
            return self._make_result(control, CheckStatus.PASS, "SSH HostbasedAuthentication is disabled.")
        return self._make_result(control, CheckStatus.FAIL,
                                 f"HostbasedAuthentication={val} (should be 'no').")

    def _check_ssh_root_login(self, control: Dict, auditor) -> CheckResult:
        cfg = self._read_sshd_config()
        val = cfg.get("PermitRootLogin", "yes").lower()
        if val in ("no", "prohibit-password", "forced-commands-only"):
            return self._make_result(control, CheckStatus.PASS, f"SSH PermitRootLogin={val} (compliant).")
        return self._make_result(control, CheckStatus.FAIL,
                                 f"PermitRootLogin={val} (should be 'no' or 'prohibit-password').")

    def _check_ssh_empty_passwords(self, control: Dict, auditor) -> CheckResult:
        cfg = self._read_sshd_config()
        val = cfg.get("PermitEmptyPasswords", "no").lower()
        if val == "no":
            return self._make_result(control, CheckStatus.PASS, "SSH PermitEmptyPasswords is disabled.")
        return self._make_result(control, CheckStatus.FAIL,
                                 f"PermitEmptyPasswords={val} (should be 'no').")

    def _check_ssh_protocol(self, control: Dict, auditor) -> CheckResult:
        cfg = self._read_sshd_config()
        # In modern OpenSSH, Protocol directive removed (default is 2)
        val = cfg.get("Protocol", "2")
        if val == "1":
            return self._make_result(control, CheckStatus.FAIL,
                                     "SSH Protocol 1 is enabled. Set Protocol 2 or remove the Protocol directive.")
        return self._make_result(control, CheckStatus.PASS,
                                 "SSH protocol is 2 (or directive absent — modern default).")

    def _check_ssh_ciphers(self, control: Dict, auditor) -> CheckResult:
        cfg = self._read_sshd_config()
        weak = ["arcfour", "3des-cbc", "blowfish-cbc", "cast128-cbc", "aes128-cbc"]
        ciphers = cfg.get("Ciphers", "")
        found_weak = [c for c in weak if c in ciphers]
        if ciphers and found_weak:
            return self._make_result(control, CheckStatus.FAIL,
                                     f"Weak ciphers configured: {found_weak}")
        return self._make_result(control, CheckStatus.PASS,
                                 "No weak SSH ciphers configured (or using secure defaults).")

    # ------------------------------------------------------------------ #
    # 5.3 PAM                                                              #
    # ------------------------------------------------------------------ #

    def _check_password_creation(self, control: Dict, auditor) -> CheckResult:
        pwquality_conf = "/etc/security/pwquality.conf"
        pam_file = "/etc/pam.d/common-password"
        issues = []

        if os.path.exists(pwquality_conf):
            try:
                with open(pwquality_conf) as f:
                    content = f.read()
                minlen_match = re.search(r"minlen\s*=\s*(\d+)", content)
                if minlen_match:
                    if int(minlen_match.group(1)) < 14:
                        issues.append(f"pwquality minlen={minlen_match.group(1)} (should be ≥14)")
                else:
                    issues.append("pwquality minlen not configured")
            except Exception:
                issues.append("Cannot read /etc/security/pwquality.conf")
        elif os.path.exists(pam_file):
            try:
                with open(pam_file) as f:
                    content = f.read()
                if "pam_pwquality" not in content and "pam_cracklib" not in content:
                    issues.append("pam_pwquality or pam_cracklib not found in PAM config")
            except Exception:
                pass
        else:
            issues.append("No password quality configuration found")

        status = CheckStatus.PASS if not issues else CheckStatus.FAIL
        details = "; ".join(issues) if issues else "Password creation requirements are configured."
        return self._make_result(control, status, details)

    # ------------------------------------------------------------------ #
    # 5.4 User Accounts                                                    #
    # ------------------------------------------------------------------ #

    def _read_login_defs(self) -> Dict[str, str]:
        result = {}
        try:
            with open("/etc/login.defs") as f:
                for line in f:
                    line = line.strip()
                    if line.startswith("#") or not line:
                        continue
                    parts = line.split()
                    if len(parts) >= 2:
                        result[parts[0]] = parts[1]
        except Exception:
            pass
        return result

    def _check_pass_max_days(self, control: Dict, auditor) -> CheckResult:
        defs = self._read_login_defs()
        val = defs.get("PASS_MAX_DAYS", "99999")
        try:
            if int(val) <= 365:
                return self._make_result(control, CheckStatus.PASS,
                                         f"PASS_MAX_DAYS={val} (≤365, compliant).")
        except ValueError:
            pass
        return self._make_result(control, CheckStatus.FAIL,
                                 f"PASS_MAX_DAYS={val} (should be ≤365).")

    def _check_pass_min_days(self, control: Dict, auditor) -> CheckResult:
        defs = self._read_login_defs()
        val = defs.get("PASS_MIN_DAYS", "0")
        try:
            if int(val) >= 1:
                return self._make_result(control, CheckStatus.PASS,
                                         f"PASS_MIN_DAYS={val} (≥1, compliant).")
        except ValueError:
            pass
        return self._make_result(control, CheckStatus.FAIL,
                                 f"PASS_MIN_DAYS={val} (should be ≥1).")

    def _check_pass_warn_age(self, control: Dict, auditor) -> CheckResult:
        defs = self._read_login_defs()
        val = defs.get("PASS_WARN_AGE", "0")
        try:
            if int(val) >= 7:
                return self._make_result(control, CheckStatus.PASS,
                                         f"PASS_WARN_AGE={val} (≥7, compliant).")
        except ValueError:
            pass
        return self._make_result(control, CheckStatus.FAIL,
                                 f"PASS_WARN_AGE={val} (should be ≥7).")

    def _check_inactive_password_lock(self, control: Dict, auditor) -> CheckResult:
        out = self._run(["useradd", "-D"])
        match = re.search(r"INACTIVE=(-?\d+)", out)
        if match:
            val = int(match.group(1))
            if 0 < val <= 30:
                return self._make_result(control, CheckStatus.PASS,
                                         f"Inactive password lock set to {val} days.")
            return self._make_result(control, CheckStatus.FAIL,
                                     f"INACTIVE={val} (should be 1-30 days).")
        return self._make_result(control, CheckStatus.FAIL,
                                 "Inactive password lock not configured (useradd -D INACTIVE not set).")

    # ------------------------------------------------------------------ #
    # 6.1 File Permissions                                                 #
    # ------------------------------------------------------------------ #

    def _check_file_perm(self, control: Dict, path: str,
                         allowed_modes: List[str], expected_uid: int = 0) -> CheckResult:
        if not os.path.exists(path):
            return self._make_result(control, CheckStatus.NOT_APPLICABLE, f"{path} does not exist.")
        mode = self._file_permissions(path)
        uid = self._file_owner(path)
        issues = []
        if uid != expected_uid:
            issues.append(f"Owner uid={uid} (expected {expected_uid})")
        if mode and mode not in allowed_modes:
            issues.append(f"Permissions {mode} (expected one of {allowed_modes})")
        status = CheckStatus.PASS if not issues else CheckStatus.FAIL
        details = "; ".join(issues) if issues else f"{path} permissions OK (mode={mode})."
        return self._make_result(control, status, details, evidence={"mode": mode, "uid": uid})

    def _check_passwd_permissions(self, control: Dict, auditor) -> CheckResult:
        return self._check_file_perm(control, "/etc/passwd", ["644", "640"])

    def _check_shadow_permissions(self, control: Dict, auditor) -> CheckResult:
        return self._check_file_perm(control, "/etc/shadow", ["640", "000", "600"])

    def _check_group_permissions(self, control: Dict, auditor) -> CheckResult:
        return self._check_file_perm(control, "/etc/group", ["644", "640"])

    def _check_gshadow_permissions(self, control: Dict, auditor) -> CheckResult:
        return self._check_file_perm(control, "/etc/gshadow", ["640", "000"])

    # ------------------------------------------------------------------ #
    # 6.2 User and Group                                                   #
    # ------------------------------------------------------------------ #

    def _check_shadow_passwords(self, control: Dict, auditor) -> CheckResult:
        try:
            with open("/etc/passwd") as f:
                for line in f:
                    parts = line.strip().split(":")
                    if len(parts) >= 2 and parts[1] not in ("x", "*", "!", "!!"):
                        return self._make_result(control, CheckStatus.FAIL,
                                                 f"Account '{parts[0]}' has password in /etc/passwd (not shadowed).")
            return self._make_result(control, CheckStatus.PASS, "All accounts use shadowed passwords.")
        except Exception as e:
            return self._make_result(control, CheckStatus.ERROR, f"Cannot read /etc/passwd: {e}")

    def _check_no_empty_passwords(self, control: Dict, auditor) -> CheckResult:
        empty = auditor.system_info.get("empty_password_users", [])
        if empty:
            return self._make_result(control, CheckStatus.FAIL,
                                     f"Accounts with empty passwords: {empty}")
        return self._make_result(control, CheckStatus.PASS, "No accounts have empty passwords.")

    def _check_uid_zero(self, control: Dict, auditor) -> CheckResult:
        users = auditor.system_info.get("users", [])
        uid_zero = [u["name"] for u in users if u.get("uid") == 0 and u["name"] != "root"]
        if uid_zero:
            return self._make_result(control, CheckStatus.FAIL,
                                     f"Non-root UID 0 accounts found: {uid_zero}")
        return self._make_result(control, CheckStatus.PASS, "root is the only UID 0 account.")
