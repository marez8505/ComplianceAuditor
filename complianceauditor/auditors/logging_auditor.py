"""
Logging and monitoring auditor.

Checks auditd, rsyslog, log retention, and log file configuration
for compliance with AU (Audit & Accountability) controls.
"""

import os
import subprocess
from typing import Any, Dict, List, Optional


def _run(cmd: List[str], default: str = "") -> str:
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
        return result.stdout.strip()
    except Exception:
        return default


def _read_file(path: str) -> Optional[str]:
    try:
        with open(path) as f:
            return f.read()
    except Exception:
        return None


class LoggingAuditor:
    """Audits logging and monitoring configuration."""

    LOG_PATHS = [
        "/var/log/syslog",
        "/var/log/messages",
        "/var/log/auth.log",
        "/var/log/secure",
        "/var/log/audit/audit.log",
        "/var/log/kern.log",
    ]

    def audit(self) -> Dict[str, Any]:
        return {
            "auditd": self._audit_auditd(),
            "rsyslog": self._audit_rsyslog(),
            "log_files": self._audit_log_files(),
            "ntp": self._audit_ntp(),
            "issues": self._collect_issues(),
        }

    def _audit_auditd(self) -> Dict[str, Any]:
        result = {
            "installed": False,
            "running": False,
            "rules_count": 0,
            "rules": [],
            "config": {},
        }
        result["installed"] = bool(
            _run(["which", "auditd"]) or
            os.path.exists("/usr/sbin/auditd") or
            os.path.exists("/sbin/auditd")
        )
        if result["installed"]:
            status = _run(["systemctl", "is-active", "auditd"])
            result["running"] = status == "active"
            if not result["running"]:
                ps = _run(["pgrep", "-x", "auditd"])
                result["running"] = bool(ps)
            rules = _run(["auditctl", "-l"])
            if rules and "No rules" not in rules:
                result["rules"] = [r for r in rules.splitlines() if r.strip()]
                result["rules_count"] = len(result["rules"])
            # auditd.conf
            conf = _read_file("/etc/audit/auditd.conf")
            if conf:
                for line in conf.splitlines():
                    line = line.strip()
                    if line and not line.startswith("#") and "=" in line:
                        k, _, v = line.partition("=")
                        result["config"][k.strip()] = v.strip()
        return result

    def _audit_rsyslog(self) -> Dict[str, Any]:
        result = {
            "installed": False,
            "running": False,
            "config_files": [],
            "remote_logging": False,
        }
        result["installed"] = bool(
            _run(["which", "rsyslogd"]) or
            os.path.exists("/usr/sbin/rsyslogd")
        )
        if result["installed"]:
            status = _run(["systemctl", "is-active", "rsyslog"])
            result["running"] = status == "active"
            if not result["running"]:
                ps = _run(["pgrep", "-x", "rsyslogd"])
                result["running"] = bool(ps)
            conf = _read_file("/etc/rsyslog.conf")
            if conf:
                result["config_files"].append("/etc/rsyslog.conf")
                result["remote_logging"] = "@@" in conf or "@" in conf
        return result

    def _audit_log_files(self) -> List[Dict[str, Any]]:
        found = []
        for path in self.LOG_PATHS:
            if os.path.exists(path):
                try:
                    stat = os.stat(path)
                    found.append({
                        "path": path,
                        "size_bytes": stat.st_size,
                        "mode": oct(stat.st_mode)[-3:],
                        "uid": stat.st_uid,
                    })
                except Exception:
                    found.append({"path": path, "error": "stat failed"})
        return found

    def _audit_ntp(self) -> Dict[str, bool]:
        result = {"chrony": False, "ntp": False, "timesyncd": False}
        for svc, key in [("chronyd", "chrony"), ("ntp", "ntp"), ("ntpd", "ntp"),
                         ("systemd-timesyncd", "timesyncd")]:
            status = _run(["systemctl", "is-active", svc])
            if status == "active":
                result[key] = True
        return result

    def _collect_issues(self) -> List[str]:
        issues = []
        auditd = self._audit_auditd()
        rsyslog = self._audit_rsyslog()
        ntp = self._audit_ntp()
        if not auditd["installed"]:
            issues.append("auditd is not installed")
        elif not auditd["running"]:
            issues.append("auditd is installed but not running")
        if auditd["rules_count"] == 0 and auditd["installed"]:
            issues.append("No auditd rules configured")
        if not rsyslog["installed"]:
            issues.append("rsyslog is not installed")
        elif not rsyslog["running"]:
            issues.append("rsyslog installed but not running")
        if not any(ntp.values()):
            issues.append("No time synchronization service active")
        return issues
