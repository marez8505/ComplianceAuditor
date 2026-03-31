"""
Cryptographic controls auditor.

Checks SSH configuration, SSL/TLS settings, key management,
and disk encryption for SC (System & Communications Protection) controls.
"""

import os
import re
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


WEAK_CIPHERS = ["arcfour", "3des-cbc", "blowfish-cbc", "cast128-cbc", "aes128-cbc", "rc4"]
WEAK_MACS = ["hmac-md5", "hmac-sha1-96", "hmac-md5-96"]
APPROVED_CIPHERS = ["aes128-ctr", "aes192-ctr", "aes256-ctr",
                    "aes128-gcm@openssh.com", "aes256-gcm@openssh.com",
                    "chacha20-poly1305@openssh.com"]
APPROVED_MACS = ["hmac-sha2-256", "hmac-sha2-512",
                 "hmac-sha2-256-etm@openssh.com", "hmac-sha2-512-etm@openssh.com",
                 "umac-128@openssh.com"]


class CryptoAuditor:
    """Audits cryptographic configuration."""

    def audit(self) -> Dict[str, Any]:
        return {
            "ssh": self._audit_ssh(),
            "disk_encryption": self._audit_disk_encryption(),
            "ssl_packages": self._audit_ssl_packages(),
            "ssh_host_keys": self._audit_ssh_host_keys(),
            "issues": [],
        }

    def _audit_ssh(self) -> Dict[str, Any]:
        result = {
            "config": {},
            "weak_ciphers": [],
            "weak_macs": [],
            "protocol_version": "2",
            "issues": [],
            "compliant": True,
        }
        config = {}
        content = _read_file("/etc/ssh/sshd_config")
        if content:
            for line in content.splitlines():
                line = line.strip()
                if line.startswith("#") or not line:
                    continue
                parts = line.split(None, 1)
                if len(parts) == 2:
                    config[parts[0]] = parts[1]
        result["config"] = config

        # Protocol
        protocol = config.get("Protocol", "2")
        result["protocol_version"] = protocol
        if str(protocol) == "1":
            result["issues"].append("SSH Protocol 1 is enabled")
            result["compliant"] = False

        # Weak ciphers
        ciphers_str = config.get("Ciphers", "")
        if ciphers_str:
            for wc in WEAK_CIPHERS:
                if wc in ciphers_str:
                    result["weak_ciphers"].append(wc)
        if result["weak_ciphers"]:
            result["issues"].append(f"Weak ciphers configured: {result['weak_ciphers']}")
            result["compliant"] = False

        # Weak MACs
        macs_str = config.get("MACs", "")
        if macs_str:
            for wm in WEAK_MACS:
                if wm in macs_str:
                    result["weak_macs"].append(wm)
        if result["weak_macs"]:
            result["issues"].append(f"Weak MACs configured: {result['weak_macs']}")
            result["compliant"] = False

        # Root login
        if config.get("PermitRootLogin", "yes").lower() not in (
                "no", "prohibit-password", "forced-commands-only"):
            result["issues"].append("PermitRootLogin not disabled")
            result["compliant"] = False

        # Empty passwords
        if config.get("PermitEmptyPasswords", "no").lower() == "yes":
            result["issues"].append("PermitEmptyPasswords is enabled")
            result["compliant"] = False

        return result

    def _audit_disk_encryption(self) -> Dict[str, Any]:
        result = {"luks_present": False, "encrypted_devices": [], "issues": []}
        lsblk = _run(["lsblk", "-o", "NAME,TYPE,FSTYPE"])
        if "crypto_LUKS" in lsblk:
            result["luks_present"] = True
            for line in lsblk.splitlines():
                if "crypto_LUKS" in line:
                    result["encrypted_devices"].append(line.split()[0])
        if not result["luks_present"]:
            result["issues"].append("No LUKS disk encryption detected")
        return result

    def _audit_ssl_packages(self) -> Dict[str, Any]:
        result = {"openssl_version": None, "openssl_path": None, "issues": []}
        openssl = _run(["openssl", "version"])
        if openssl:
            result["openssl_version"] = openssl
            which = _run(["which", "openssl"])
            result["openssl_path"] = which
            # Check for old TLS versions (heuristic — version based)
            if "OpenSSL 1.0" in openssl:
                result["issues"].append(f"OpenSSL 1.0.x detected ({openssl}) — consider upgrading")
        else:
            result["issues"].append("openssl not found")
        return result

    def _audit_ssh_host_keys(self) -> List[Dict[str, str]]:
        keys = []
        key_dir = "/etc/ssh"
        if not os.path.isdir(key_dir):
            return keys
        for fname in os.listdir(key_dir):
            if fname.startswith("ssh_host_") and fname.endswith("_key.pub"):
                path = os.path.join(key_dir, fname)
                content = _read_file(path)
                if content:
                    key_type = "unknown"
                    if "ssh-rsa" in content:
                        key_type = "RSA"
                    elif "ecdsa" in content:
                        key_type = "ECDSA"
                    elif "ssh-ed25519" in content:
                        key_type = "Ed25519"
                    elif "ssh-dss" in content:
                        key_type = "DSA (WEAK)"
                    keys.append({"file": fname, "type": key_type})
        return keys
