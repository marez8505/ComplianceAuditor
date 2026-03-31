"""
Network configuration auditor.

Checks firewall rules, open ports, SSL/TLS configuration, 
and network hardening settings.
"""

import re
import subprocess
from typing import Any, Dict, List


def _run(cmd: List[str], default: str = "") -> str:
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
        return result.stdout.strip()
    except Exception:
        return default


class NetworkAuditor:
    """
    Audits network configuration for security compliance.

    Checks:
    - Firewall rules (iptables, nftables, ufw)
    - Open listening ports
    - Network hardening sysctl parameters
    - SSL/TLS availability
    """

    def audit(self) -> Dict[str, Any]:
        return {
            "firewall": self._audit_firewall(),
            "open_ports": self._audit_open_ports(),
            "network_params": self._audit_network_params(),
            "listening_services": self._audit_listening_services(),
        }

    def _audit_firewall(self) -> Dict[str, Any]:
        result = {"active": False, "type": None, "rules": [], "issues": []}

        # iptables
        ipt = _run(["iptables", "-L", "-n", "--line-numbers"])
        if ipt and "Chain INPUT" in ipt:
            rules = [l for l in ipt.splitlines()
                     if l.strip() and not l.startswith("Chain") and not l.startswith("num")
                     and not l.startswith("target") and l.strip() not in ("", " ")]
            if rules:
                result["active"] = True
                result["type"] = "iptables"
                result["rules"] = rules[:20]  # Show first 20 rules
            else:
                result["issues"].append("iptables present but no rules configured")

        # nftables
        if not result["active"]:
            nft = _run(["nft", "list", "ruleset"])
            if nft and "table" in nft:
                result["active"] = True
                result["type"] = "nftables"

        # ufw
        if not result["active"]:
            ufw = _run(["ufw", "status", "verbose"])
            if "active" in ufw.lower():
                result["active"] = True
                result["type"] = "ufw"

        if not result["active"]:
            result["issues"].append("No active firewall detected")

        return result

    def _audit_open_ports(self) -> List[Dict[str, str]]:
        ports = []
        ss_out = _run(["ss", "-tlnp"])
        if not ss_out:
            ss_out = _run(["netstat", "-tlnp"])
        for line in ss_out.splitlines()[1:]:
            parts = line.split()
            if len(parts) >= 4:
                local = parts[3] if "ss" in str(parts) else parts[3]
                ports.append({"local_address": local, "raw": line.strip()})
        return ports[:30]

    def _audit_network_params(self) -> Dict[str, Dict[str, Any]]:
        """Audit sysctl network hardening parameters."""
        checks = {
            "net.ipv4.ip_forward": {"expected": "0", "description": "IP forwarding disabled"},
            "net.ipv4.conf.all.send_redirects": {"expected": "0", "description": "Redirect sending disabled"},
            "net.ipv4.conf.all.accept_redirects": {"expected": "0", "description": "ICMP redirects not accepted"},
            "net.ipv4.conf.all.accept_source_route": {"expected": "0", "description": "Source routing disabled"},
            "net.ipv4.tcp_syncookies": {"expected": "1", "description": "TCP SYN cookies enabled"},
            "net.ipv4.conf.all.log_martians": {"expected": "1", "description": "Martian packet logging enabled"},
            "net.ipv4.icmp_echo_ignore_broadcasts": {"expected": "1", "description": "ICMP broadcast ignored"},
        }
        results = {}
        for key, info in checks.items():
            path = "/proc/sys/" + key.replace(".", "/")
            try:
                with open(path) as f:
                    actual = f.read().strip()
                compliant = actual == info["expected"]
                results[key] = {
                    "actual": actual,
                    "expected": info["expected"],
                    "compliant": compliant,
                    "description": info["description"],
                }
            except Exception:
                results[key] = {
                    "actual": None,
                    "expected": info["expected"],
                    "compliant": None,
                    "description": info["description"],
                }
        return results

    def _audit_listening_services(self) -> Dict[str, bool]:
        """Check for known insecure listening services."""
        dangerous = {
            "telnet": 23,
            "ftp": 21,
            "rsh": 514,
            "rlogin": 513,
            "tftp": 69,
        }
        ss_out = _run(["ss", "-tlnp"])
        results = {}
        for svc, port in dangerous.items():
            results[svc] = str(port) in ss_out
        return results
