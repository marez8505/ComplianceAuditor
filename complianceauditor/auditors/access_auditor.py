"""
Access control auditor.

Checks user accounts, group memberships, sudo configuration, 
and password policies for compliance with AC and IA controls.
"""

import os
import re
from typing import Any, Dict, List, Optional


def _read_file(path: str) -> Optional[str]:
    try:
        with open(path) as f:
            return f.read()
    except Exception:
        return None


class AccessAuditor:
    """Audits access control and authentication configuration."""

    def audit(self) -> Dict[str, Any]:
        return {
            "users": self._audit_users(),
            "password_policy": self._audit_password_policy(),
            "sudo": self._audit_sudo(),
            "privileged_accounts": self._audit_privileged_accounts(),
            "inactive_accounts": self._audit_inactive_accounts(),
        }

    def _audit_users(self) -> Dict[str, Any]:
        result = {
            "total": 0,
            "uid_zero": [],
            "no_login_shell": [],
            "empty_passwords": [],
            "issues": [],
        }
        passwd = _read_file("/etc/passwd")
        if not passwd:
            result["issues"].append("Cannot read /etc/passwd")
            return result

        for line in passwd.splitlines():
            parts = line.split(":")
            if len(parts) < 7:
                continue
            result["total"] += 1
            name, _, uid_s, _, _, home, shell = parts[:7]
            try:
                uid = int(uid_s)
            except ValueError:
                continue

            if uid == 0 and name != "root":
                result["uid_zero"].append(name)
                result["issues"].append(f"Non-root UID 0 account: {name}")

            if shell in ("/sbin/nologin", "/usr/sbin/nologin", "/bin/false"):
                result["no_login_shell"].append(name)

        shadow = _read_file("/etc/shadow")
        if shadow:
            for line in shadow.splitlines():
                parts = line.split(":")
                if len(parts) >= 2 and parts[1] == "":
                    result["empty_passwords"].append(parts[0])
                    result["issues"].append(f"Empty password: {parts[0]}")

        return result

    def _audit_password_policy(self) -> Dict[str, Any]:
        result = {
            "login_defs": {},
            "pwquality": {},
            "pam_faillock": False,
            "issues": [],
        }
        login_defs = _read_file("/etc/login.defs")
        if login_defs:
            for line in login_defs.splitlines():
                line = line.strip()
                if line.startswith("#") or not line:
                    continue
                parts = line.split()
                if len(parts) >= 2:
                    result["login_defs"][parts[0]] = parts[1]

        max_days = result["login_defs"].get("PASS_MAX_DAYS", "99999")
        min_days = result["login_defs"].get("PASS_MIN_DAYS", "0")
        min_len = result["login_defs"].get("PASS_MIN_LEN", "0")
        warn_age = result["login_defs"].get("PASS_WARN_AGE", "0")

        try:
            if int(max_days) > 365:
                result["issues"].append(f"PASS_MAX_DAYS={max_days} exceeds 365")
            if int(min_days) < 1:
                result["issues"].append(f"PASS_MIN_DAYS={min_days} should be ≥1")
            if int(min_len) < 8:
                result["issues"].append(f"PASS_MIN_LEN={min_len} should be ≥8")
            if int(warn_age) < 7:
                result["issues"].append(f"PASS_WARN_AGE={warn_age} should be ≥7")
        except ValueError:
            pass

        pwq = _read_file("/etc/security/pwquality.conf")
        if pwq:
            m = re.search(r"minlen\s*=\s*(\d+)", pwq)
            if m:
                result["pwquality"]["minlen"] = int(m.group(1))
                if int(m.group(1)) < 14:
                    result["issues"].append(f"pwquality minlen={m.group(1)} should be ≥14")

        for pam_file in ["/etc/pam.d/common-auth", "/etc/pam.d/system-auth"]:
            content = _read_file(pam_file)
            if content and ("pam_faillock" in content or "pam_tally" in content):
                result["pam_faillock"] = True
                break

        if not result["pam_faillock"]:
            result["issues"].append("No account lockout policy (pam_faillock) configured")

        return result

    def _audit_sudo(self) -> Dict[str, Any]:
        result = {"nopasswd_entries": [], "sudo_group": False, "wheel_group": False, "issues": []}
        sudoers = _read_file("/etc/sudoers")
        if sudoers:
            for line in sudoers.splitlines():
                if "NOPASSWD" in line and not line.strip().startswith("#"):
                    result["nopasswd_entries"].append(line.strip())
        sudoers_d = "/etc/sudoers.d"
        if os.path.isdir(sudoers_d):
            for fname in os.listdir(sudoers_d):
                content = _read_file(os.path.join(sudoers_d, fname))
                if content and "NOPASSWD" in content:
                    for line in content.splitlines():
                        if "NOPASSWD" in line and not line.strip().startswith("#"):
                            result["nopasswd_entries"].append(line.strip())
        groups = _read_file("/etc/group")
        if groups:
            result["sudo_group"] = any(l.startswith("sudo:") for l in groups.splitlines())
            result["wheel_group"] = any(l.startswith("wheel:") for l in groups.splitlines())
        if result["nopasswd_entries"]:
            result["issues"].append(f"NOPASSWD sudo entries found: {len(result['nopasswd_entries'])}")
        return result

    def _audit_privileged_accounts(self) -> List[str]:
        """Return list of accounts in sudo/wheel groups."""
        privileged = []
        groups = _read_file("/etc/group")
        if groups:
            for line in groups.splitlines():
                parts = line.split(":")
                if len(parts) >= 4 and parts[0] in ("sudo", "wheel", "adm"):
                    members = parts[3].split(",")
                    privileged.extend([m.strip() for m in members if m.strip()])
        return list(set(privileged))

    def _audit_inactive_accounts(self) -> List[str]:
        """Return accounts that have never logged in (heuristic)."""
        no_login = []
        passwd = _read_file("/etc/passwd")
        if not passwd:
            return no_login
        for line in passwd.splitlines():
            parts = line.split(":")
            if len(parts) < 7:
                continue
            name, _, uid_s, _, _, _, shell = parts[:7]
            try:
                uid = int(uid_s)
            except ValueError:
                continue
            if uid >= 1000 and shell not in ("/sbin/nologin", "/usr/sbin/nologin", "/bin/false"):
                no_login.append(name)
        return no_login
