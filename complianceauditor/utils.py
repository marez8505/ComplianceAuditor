"""
Utility functions for ComplianceAuditor.

Provides helpers for output formatting, file I/O, system detection,
and common operations used across the framework.
"""

import json
import os
import platform
import sys
from datetime import datetime
from typing import Any, Dict, List, Optional


# ANSI colors
_RED = "\033[91m"
_GREEN = "\033[92m"
_YELLOW = "\033[33m"
_ORANGE = "\033[93m"
_BLUE = "\033[94m"
_CYAN = "\033[96m"
_BOLD = "\033[1m"
_DIM = "\033[2m"
_RESET = "\033[0m"

COLORS_ENABLED = sys.stdout.isatty()


def color_enabled() -> bool:
    return COLORS_ENABLED


def c(text: str, code: str, enabled: bool = True) -> str:
    """Apply ANSI color code if enabled."""
    if not enabled or not COLORS_ENABLED:
        return text
    return f"{code}{text}{_RESET}"


def bold(text: str) -> str:
    return c(text, _BOLD)


def success(text: str) -> str:
    return c(f"✓ {text}", _GREEN)


def error(text: str) -> str:
    return c(f"✗ {text}", _RED)


def warn(text: str) -> str:
    return c(f"⚠ {text}", _YELLOW)


def info(text: str) -> str:
    return c(f"ℹ {text}", _BLUE)


def print_banner() -> None:
    """Print the ComplianceAuditor ASCII banner."""
    banner = f"""{_BOLD}{_CYAN}
╔═══════════════════════════════════════════════════════════════════╗
║           ComplianceAuditor v1.0.0                               ║
║           Security Compliance Auditing Framework                  ║
║                                                                   ║
║  Frameworks: NIST 800-53 Rev 5 | CIS Linux | PCI-DSS 4.0 | HIPAA ║
║  Author: Edward Marez | License: MIT                              ║
║  Covers: CSIS-3313 Risk Management & CSIS-4323 IT Security Audit  ║
╚═══════════════════════════════════════════════════════════════════╝{_RESET}
"""
    print(banner)


def format_timestamp(ts: Optional[str] = None) -> str:
    """Return a formatted UTC timestamp."""
    if ts:
        return ts
    return datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC")


def load_json_file(path: str) -> Dict[str, Any]:
    """Load and return a JSON file."""
    with open(path) as f:
        return json.load(f)


def save_json_file(data: Dict[str, Any], path: str, indent: int = 2) -> None:
    """Save data to a JSON file."""
    with open(path, "w") as f:
        json.dump(data, f, indent=indent)


def ensure_dir(path: str) -> str:
    """Create directory if it doesn't exist. Returns the path."""
    os.makedirs(path, exist_ok=True)
    return path


def is_linux() -> bool:
    return platform.system().lower() == "linux"


def is_root() -> bool:
    return os.geteuid() == 0 if hasattr(os, "geteuid") else False


def system_info_summary() -> str:
    """Return a one-line system info string."""
    try:
        import socket
        hostname = socket.gethostname()
    except Exception:
        hostname = "unknown"

    kernel = platform.release()
    dist = ""
    try:
        with open("/etc/os-release") as f:
            for line in f:
                if line.startswith("PRETTY_NAME="):
                    dist = line.split("=", 1)[1].strip().strip('"')
                    break
    except Exception:
        dist = platform.version()

    uid_str = f"uid={os.getuid()}" if hasattr(os, "getuid") else ""
    return f"{hostname} | {dist} | kernel {kernel} | {uid_str}"


def print_separator(char: str = "─", width: int = 70) -> None:
    print(char * width)


def truncate(text: str, max_len: int = 80) -> str:
    if len(text) <= max_len:
        return text
    return text[:max_len - 3] + "..."


def framework_display_name(fw_id: str) -> str:
    """Map framework ID to display name."""
    names = {
        "nist": "NIST 800-53 Rev 5",
        "cis-linux": "CIS Benchmarks for Linux",
        "pci": "PCI-DSS 4.0",
        "hipaa": "HIPAA Security Rule",
    }
    return names.get(fw_id, fw_id.upper())


def risk_level_to_emoji(level: str) -> str:
    return {
        "CRITICAL": "🔴",
        "HIGH": "🟠",
        "MEDIUM": "🟡",
        "LOW": "🟢",
        "INFO": "🔵",
    }.get(level.upper(), "⚪")


def format_compliance_bar(pct: float, width: int = 20) -> str:
    """Return an ASCII progress bar for a compliance percentage."""
    filled = int((pct / 100) * width)
    empty = width - filled
    return f"[{'█' * filled}{'░' * empty}] {pct:.1f}%"


def parse_framework_list(spec: str) -> List[str]:
    """Parse a comma-separated framework specification string."""
    valid = {"nist", "cis-linux", "cis", "pci", "hipaa", "all"}
    parts = [p.strip().lower() for p in spec.split(",")]
    result = []
    for p in parts:
        if p == "all":
            result = ["nist", "cis-linux", "pci", "hipaa"]
            return result
        if p == "cis":
            result.append("cis-linux")
        elif p in valid:
            result.append(p)
        else:
            print(warn(f"Unknown framework: '{p}'. Valid: nist, cis-linux, pci, hipaa, all"))
    return result or ["nist"]
