"""
System auditor — collects live system configuration data.

Reads system files and runs commands to build a system_info dict that
all framework checks consume. Designed to run gracefully without root.
"""

import os
import re
import socket
import subprocess
from typing import Any, Dict, List, Optional


def _run(cmd: List[str], default: str = "") -> str:
    """Run a shell command and return stdout, or default on failure."""
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
        return result.stdout.strip()
    except Exception:
        return default


def _read_file(path: str) -> Optional[str]:
    """Read a text file, returning None if unavailable."""
    try:
        with open(path) as f:
            return f.read()
    except Exception:
        return None


class SystemAuditor:
    """
    Collects system configuration data for compliance checks.

    After calling collect(), system_info contains:
      hostname, os_info, users, empty_password_users, login_defs,
      ssh_config, pam_config, file_permissions, sysctl, network,
      logging, security_tools, services, sudo_config, pending_updates,
      time_sync
    """

    def __init__(self):
        self.system_info: Dict[str, Any] = {}

    def collect(self) -> Dict[str, Any]:
        """Run all collection routines and return system_info."""
        self.system_info["hostname"] = self._collect_hostname()
        self.system_info["os_info"] = self._collect_os_info()
        self.system_info["users"] = self._collect_users()
        self.system_info["empty_password_users"] = self._collect_empty_passwords()
        self.system_info["login_defs"] = self._collect_login_defs()
        self.system_info["ssh_config"] = self._collect_ssh_config()
        self.system_info["pam_config"] = self._collect_pam_config()
        self.system_info["file_permissions"] = self._collect_file_permissions()
        self.system_info["sysctl"] = self._collect_sysctl()
        self.system_info["network"] = self._collect_network()
        self.system_info["logging"] = self._collect_logging()
        self.system_info["security_tools"] = self._collect_security_tools()
        self.system_info["services"] = self._collect_services()
        self.system_info["sudo_config"] = self._collect_sudo_config()
        self.system_info["pending_updates"] = self._collect_pending_updates()
        self.system_info["time_sync"] = self._collect_time_sync()
        return self.system_info

    # ------------------------------------------------------------------ #
    # Collection methods                                                   #
    # ------------------------------------------------------------------ #

    def _collect_hostname(self) -> str:
        try:
            return socket.gethostname()
        except Exception:
            return _run(["hostname"]) or "unknown"

    def _collect_os_info(self) -> Dict[str, str]:
        info = {}
        os_release = _read_file("/etc/os-release")
        if os_release:
            for line in os_release.splitlines():
                if "=" in line:
                    k, _, v = line.partition("=")
                    info[k.strip()] = v.strip().strip('"')
        uname = _run(["uname", "-r"])
        info["kernel"] = uname
        return info

    def _collect_users(self) -> List[Dict[str, Any]]:
        """Parse /etc/passwd into a list of user dicts."""
        users = []
        content = _read_file("/etc/passwd")
        if not content:
            return users
        for line in content.splitlines():
            parts = line.split(":")
            if len(parts) < 7:
                continue
            try:
                users.append({
                    "name": parts[0],
                    "uid": int(parts[2]),
                    "gid": int(parts[3]),
                    "home": parts[5],
                    "shell": parts[6],
                })
            except (ValueError, IndexError):
                continue
        return users

    def _collect_empty_passwords(self) -> List[str]:
        """Detect accounts with empty password fields in /etc/shadow."""
        empty = []
        content = _read_file("/etc/shadow")
        if not content:
            return empty
        for line in content.splitlines():
            parts = line.split(":")
            if len(parts) >= 2 and parts[1] == "":
                empty.append(parts[0])
        return empty

    def _collect_login_defs(self) -> Dict[str, str]:
        """Parse /etc/login.defs for password policy settings."""
        defs = {}
        content = _read_file("/etc/login.defs")
        if not content:
            return defs
        for line in content.splitlines():
            line = line.strip()
            if line.startswith("#") or not line:
                continue
            parts = line.split()
            if len(parts) >= 2:
                defs[parts[0]] = parts[1]
        return defs

    def _collect_ssh_config(self) -> Dict[str, str]:
        """Parse /etc/ssh/sshd_config."""
        config = {}
        content = _read_file("/etc/ssh/sshd_config")
        if not content:
            return config
        for line in content.splitlines():
            line = line.strip()
            if line.startswith("#") or not line:
                continue
            parts = line.split(None, 1)
            if len(parts) == 2:
                config[parts[0]] = parts[1]
        return config

    def _collect_pam_config(self) -> Dict[str, Any]:
        """Check PAM configuration for faillock/tally and pwquality."""
        result = {
            "faillock_configured": False,
            "tally_configured": False,
            "pwquality_configured": False,
            "minlen": None,
        }
        pam_files = [
            "/etc/pam.d/common-auth",
            "/etc/pam.d/system-auth",
            "/etc/pam.d/password-auth",
        ]
        for pam_file in pam_files:
            content = _read_file(pam_file)
            if not content:
                continue
            if "pam_faillock" in content:
                result["faillock_configured"] = True
            if "pam_tally2" in content or "pam_tally" in content:
                result["tally_configured"] = True

        pam_pw_files = ["/etc/pam.d/common-password"]
        for pf in pam_pw_files:
            content = _read_file(pf)
            if content and ("pam_pwquality" in content or "pam_cracklib" in content):
                result["pwquality_configured"] = True

        pwq = _read_file("/etc/security/pwquality.conf")
        if pwq:
            result["pwquality_configured"] = True
            m = re.search(r"minlen\s*=\s*(\d+)", pwq)
            if m:
                result["minlen"] = int(m.group(1))

        return result

    def _collect_file_permissions(self) -> Dict[str, Dict[str, Any]]:
        """Check permissions on security-critical files."""
        targets = [
            "/etc/passwd",
            "/etc/shadow",
            "/etc/group",
            "/etc/gshadow",
            "/etc/sudoers",
            "/etc/ssh/sshd_config",
            "/etc/crontab",
        ]
        result = {}
        for path in targets:
            if not os.path.exists(path):
                continue
            try:
                stat = os.stat(path)
                mode = oct(stat.st_mode)[-3:]
                world_writable = (stat.st_mode & 0o002) != 0
                result[path] = {
                    "mode": mode,
                    "uid": stat.st_uid,
                    "gid": stat.st_gid,
                    "world_writable": world_writable,
                }
            except Exception as e:
                result[path] = {"error": str(e)}
        return result

    def _collect_sysctl(self) -> Dict[str, str]:
        """Read key sysctl values from /proc/sys."""
        keys = {
            "net.ipv4.ip_forward": "net/ipv4/ip_forward",
            "net.ipv4.conf.all.send_redirects": "net/ipv4/conf/all/send_redirects",
            "net.ipv4.conf.all.accept_redirects": "net/ipv4/conf/all/accept_redirects",
            "net.ipv4.conf.all.accept_source_route": "net/ipv4/conf/all/accept_source_route",
            "net.ipv4.tcp_syncookies": "net/ipv4/tcp_syncookies",
            "net.ipv6.conf.all.accept_redirects": "net/ipv6/conf/all/accept_redirects",
            "net.ipv6.conf.all.accept_source_route": "net/ipv6/conf/all/accept_source_route",
        }
        result = {}
        for k, path_suffix in keys.items():
            val = _read_file(f"/proc/sys/{path_suffix}")
            if val is not None:
                result[k] = val.strip()
        return result

    def _collect_network(self) -> Dict[str, Any]:
        """Check network configuration: open ports, firewall status."""
        result = {"firewall_active": False, "open_ports": [], "interfaces": []}

        # Check iptables
        ipt = _run(["iptables", "-L", "-n"])
        if ipt and "Chain INPUT" in ipt:
            # Check if there are any non-default rules
            lines = [l for l in ipt.splitlines()
                     if l.strip() and not l.startswith("Chain") and not l.startswith("target")]
            result["firewall_active"] = len(lines) > 0
            result["iptables_rules"] = len(lines)

        # Try nftables
        if not result["firewall_active"]:
            nft = _run(["nft", "list", "ruleset"])
            if nft and "table" in nft:
                result["firewall_active"] = True

        # Try ufw
        if not result["firewall_active"]:
            ufw = _run(["ufw", "status"])
            if "active" in ufw.lower():
                result["firewall_active"] = True

        # Open ports
        ss_out = _run(["ss", "-tlnp"])
        if not ss_out:
            ss_out = _run(["netstat", "-tlnp"])
        result["open_ports_raw"] = ss_out[:2000]  # Truncate for storage

        # Interfaces
        ip_out = _run(["ip", "addr"])
        if ip_out:
            interfaces = re.findall(r"^\d+: (\S+):", ip_out, re.MULTILINE)
            result["interfaces"] = interfaces

        return result

    def _collect_logging(self) -> Dict[str, Any]:
        """Check auditd and rsyslog status."""
        result = {
            "auditd_installed": False,
            "auditd_running": False,
            "rsyslog_installed": False,
            "rsyslog_running": False,
            "audit_rules": [],
            "log_files": [],
        }

        # Check auditd
        result["auditd_installed"] = bool(
            _run(["which", "auditd"]) or
            os.path.exists("/sbin/auditd") or
            os.path.exists("/usr/sbin/auditd")
        )

        if result["auditd_installed"]:
            status = _run(["systemctl", "is-active", "auditd"])
            result["auditd_running"] = status == "active"
            if not result["auditd_running"]:
                ps = _run(["pgrep", "-x", "auditd"])
                result["auditd_running"] = bool(ps)

            # Get audit rules
            rules_raw = _run(["auditctl", "-l"])
            if rules_raw and "No rules" not in rules_raw:
                result["audit_rules"] = [r for r in rules_raw.splitlines() if r.strip()]

        # Check rsyslog
        result["rsyslog_installed"] = bool(
            _run(["which", "rsyslogd"]) or
            os.path.exists("/usr/sbin/rsyslogd")
        )
        if result["rsyslog_installed"]:
            status = _run(["systemctl", "is-active", "rsyslog"])
            result["rsyslog_running"] = status == "active"
            if not result["rsyslog_running"]:
                ps = _run(["pgrep", "-x", "rsyslogd"])
                result["rsyslog_running"] = bool(ps)

        # Log files present
        for logfile in ["/var/log/syslog", "/var/log/messages", "/var/log/auth.log",
                        "/var/log/audit/audit.log"]:
            if os.path.exists(logfile):
                result["log_files"].append(logfile)

        return result

    def _collect_security_tools(self) -> Dict[str, bool]:
        """Detect installed security tools."""
        tools = {
            "clamav": bool(_run(["which", "clamscan"])),
            "aide": bool(_run(["which", "aide"])),
            "rkhunter": bool(_run(["which", "rkhunter"])),
            "chkrootkit": bool(_run(["which", "chkrootkit"])),
            "ossec": os.path.exists("/var/ossec"),
            "tripwire": bool(_run(["which", "tripwire"])),
            "luks": False,
        }
        # Check LUKS
        lsblk = _run(["lsblk", "-o", "FSTYPE"])
        if "crypto_LUKS" in lsblk:
            tools["luks"] = True
        return tools

    def _collect_services(self) -> Dict[str, Dict[str, bool]]:
        """Check status of security-relevant services."""
        service_names = ["telnet", "rsh", "rlogin", "rexec", "ftp", "tftp",
                         "xinetd", "nis", "cups", "avahi-daemon",
                         "sshd", "ssh", "auditd", "rsyslog", "cron", "crond"]
        result = {}
        for svc in service_names:
            status = _run(["systemctl", "is-active", svc])
            active = status == "active"
            if not active:
                # Fallback: check process list
                ps = _run(["pgrep", "-x", svc])
                active = bool(ps)
            result[svc] = {"active": active, "status": status}
        return result

    def _collect_sudo_config(self) -> Dict[str, Any]:
        """Check sudoers for NOPASSWD entries."""
        result = {"nopasswd_users": [], "sudo_group_exists": False}
        sudoers_content = _read_file("/etc/sudoers")
        if sudoers_content:
            for line in sudoers_content.splitlines():
                if "NOPASSWD" in line and not line.strip().startswith("#"):
                    result["nopasswd_users"].append(line.strip())
        # Check /etc/sudoers.d/
        sudoers_d = "/etc/sudoers.d"
        if os.path.isdir(sudoers_d):
            for fname in os.listdir(sudoers_d):
                content = _read_file(os.path.join(sudoers_d, fname))
                if content and "NOPASSWD" in content:
                    for line in content.splitlines():
                        if "NOPASSWD" in line and not line.strip().startswith("#"):
                            result["nopasswd_users"].append(line.strip())
        # Check if sudo group exists
        groups_content = _read_file("/etc/group")
        if groups_content:
            result["sudo_group_exists"] = any(
                line.startswith("sudo:") or line.startswith("wheel:")
                for line in groups_content.splitlines()
            )
        return result

    def _collect_pending_updates(self) -> Dict[str, int]:
        """Check for pending system updates."""
        result = {"total_count": 0, "security_count": 0}
        # Debian/Ubuntu
        apt_check = _run(["apt-get", "--just-print", "upgrade"])
        if apt_check:
            upgrades = re.findall(r"(\d+) upgraded", apt_check)
            if upgrades:
                result["total_count"] = int(upgrades[0])
            # Security updates (approximate)
            security = len([l for l in apt_check.splitlines() if "security" in l.lower()])
            result["security_count"] = security
        return result

    def _collect_time_sync(self) -> Dict[str, bool]:
        """Check for time synchronization services."""
        result = {"ntp_running": False, "chrony_running": False, "timesyncd_running": False}
        for svc, key in [("ntp", "ntp_running"), ("ntpd", "ntp_running"),
                         ("chronyd", "chrony_running"), ("chrony", "chrony_running"),
                         ("systemd-timesyncd", "timesyncd_running")]:
            status = _run(["systemctl", "is-active", svc])
            if status == "active":
                result[key] = True
        return result
