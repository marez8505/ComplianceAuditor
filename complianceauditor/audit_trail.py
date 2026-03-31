"""
Audit trail logger with timestamps and hash verification.

Maintains a tamper-evident log of all audit activities using
SHA-256 hash chaining to detect log tampering.

Compliant with:
  NIST AU-3 (Content of Audit Records)
  NIST AU-8 (Time Stamps)
  NIST AU-12 (Audit Record Generation)
  PCI-DSS 10.1 (Audit logs to track access)
  HIPAA 164.312(b) (Audit Controls)
"""

import hashlib
import json
import os
import socket
from datetime import datetime
from typing import Any, Dict, List, Optional


def _timestamp() -> str:
    return datetime.utcnow().isoformat() + "Z"


def _sha256(data: str) -> str:
    return hashlib.sha256(data.encode("utf-8")).hexdigest()


class AuditTrailEntry:
    """A single entry in the audit trail."""

    def __init__(
        self,
        event_type: str,
        actor: str,
        action: str,
        resource: str,
        outcome: str,
        details: Optional[Dict[str, Any]] = None,
        previous_hash: str = "0" * 64,
    ):
        self.timestamp = _timestamp()
        self.event_type = event_type
        self.actor = actor
        self.action = action
        self.resource = resource
        self.outcome = outcome
        self.details = details or {}
        self.hostname = _get_hostname()
        self.sequence: Optional[int] = None
        self.previous_hash = previous_hash
        self.entry_hash: str = ""
        self._compute_hash()

    def _compute_hash(self) -> None:
        """Compute SHA-256 hash of this entry chained with the previous entry hash."""
        content = json.dumps({
            "timestamp": self.timestamp,
            "event_type": self.event_type,
            "actor": self.actor,
            "action": self.action,
            "resource": self.resource,
            "outcome": self.outcome,
            "hostname": self.hostname,
            "previous_hash": self.previous_hash,
        }, sort_keys=True)
        self.entry_hash = _sha256(content)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "sequence": self.sequence,
            "timestamp": self.timestamp,
            "event_type": self.event_type,
            "actor": self.actor,
            "action": self.action,
            "resource": self.resource,
            "outcome": self.outcome,
            "hostname": self.hostname,
            "details": self.details,
            "previous_hash": self.previous_hash,
            "entry_hash": self.entry_hash,
        }


def _get_hostname() -> str:
    try:
        return socket.gethostname()
    except Exception:
        return "unknown"


class AuditTrail:
    """
    Tamper-evident audit trail log.

    Records all audit activities with timestamps and SHA-256 hash chaining.
    The chain can be verified to detect if any entries have been modified.

    Usage:
        trail = AuditTrail()
        trail.log_audit_start("nist", "user1")
        trail.log_check("nist", "AC-7", "PASS", "Account lockout configured")
        trail.save("/tmp/audit_trail.json")
    """

    EVENT_TYPES = {
        "AUDIT_START": "Audit session started",
        "AUDIT_END": "Audit session completed",
        "CHECK_PERFORMED": "Compliance check executed",
        "REPORT_GENERATED": "Audit report generated",
        "RISK_ASSESSED": "Risk assessment performed",
        "CONFIGURATION_READ": "System configuration read",
        "ERROR": "Error occurred during audit",
        "FRAMEWORK_LOADED": "Compliance framework loaded",
    }

    def __init__(self, trail_file: Optional[str] = None):
        self.entries: List[AuditTrailEntry] = []
        self.trail_file = trail_file
        self._sequence = 0
        self._last_hash = "0" * 64

        # Load existing trail if file provided
        if trail_file and os.path.exists(trail_file):
            self._load(trail_file)

    def _add_entry(self, entry: AuditTrailEntry) -> None:
        self._sequence += 1
        entry.sequence = self._sequence
        entry.previous_hash = self._last_hash
        entry._compute_hash()
        self._last_hash = entry.entry_hash
        self.entries.append(entry)

    def log_audit_start(self, framework: str, actor: str = "system") -> None:
        """Record the start of an audit session."""
        entry = AuditTrailEntry(
            event_type="AUDIT_START",
            actor=actor,
            action="START_AUDIT",
            resource=f"framework:{framework}",
            outcome="SUCCESS",
            details={"framework": framework, "timestamp": _timestamp()},
            previous_hash=self._last_hash,
        )
        self._add_entry(entry)

    def log_audit_end(
        self, framework: str, actor: str = "system",
        checks_run: int = 0, passed: int = 0, failed: int = 0
    ) -> None:
        """Record the completion of an audit session."""
        entry = AuditTrailEntry(
            event_type="AUDIT_END",
            actor=actor,
            action="END_AUDIT",
            resource=f"framework:{framework}",
            outcome="SUCCESS",
            details={
                "framework": framework,
                "checks_run": checks_run,
                "passed": passed,
                "failed": failed,
            },
            previous_hash=self._last_hash,
        )
        self._add_entry(entry)

    def log_check(
        self,
        framework: str,
        control_id: str,
        status: str,
        details: str = "",
        actor: str = "system",
    ) -> None:
        """Record a single compliance check."""
        entry = AuditTrailEntry(
            event_type="CHECK_PERFORMED",
            actor=actor,
            action="CHECK_CONTROL",
            resource=f"{framework}:{control_id}",
            outcome=status,
            details={"control_id": control_id, "details": details[:500]},
            previous_hash=self._last_hash,
        )
        self._add_entry(entry)

    def log_report_generated(
        self, report_path: str, fmt: str, report_type: str, actor: str = "system"
    ) -> None:
        """Record report generation."""
        entry = AuditTrailEntry(
            event_type="REPORT_GENERATED",
            actor=actor,
            action="GENERATE_REPORT",
            resource=report_path,
            outcome="SUCCESS",
            details={"format": fmt, "type": report_type, "path": report_path},
            previous_hash=self._last_hash,
        )
        self._add_entry(entry)

    def log_error(
        self, context: str, error: str, actor: str = "system"
    ) -> None:
        """Record an error event."""
        entry = AuditTrailEntry(
            event_type="ERROR",
            actor=actor,
            action="ERROR",
            resource=context,
            outcome="ERROR",
            details={"error": str(error)[:500]},
            previous_hash=self._last_hash,
        )
        self._add_entry(entry)

    def log_framework_loaded(self, framework: str, control_count: int,
                             actor: str = "system") -> None:
        """Record framework loading."""
        entry = AuditTrailEntry(
            event_type="FRAMEWORK_LOADED",
            actor=actor,
            action="LOAD_FRAMEWORK",
            resource=f"framework:{framework}",
            outcome="SUCCESS",
            details={"framework": framework, "control_count": control_count},
            previous_hash=self._last_hash,
        )
        self._add_entry(entry)

    def verify_chain(self) -> Dict[str, Any]:
        """
        Verify the hash chain integrity.

        Returns:
            Dict with 'valid' (bool), 'entries_verified' (int),
            and 'broken_at' (sequence number if invalid).
        """
        if not self.entries:
            return {"valid": True, "entries_verified": 0, "broken_at": None}

        prev_hash = "0" * 64
        for entry in self.entries:
            if entry.previous_hash != prev_hash:
                return {
                    "valid": False,
                    "entries_verified": entry.sequence - 1,
                    "broken_at": entry.sequence,
                    "message": f"Hash chain broken at sequence {entry.sequence}",
                }
            # Recompute hash
            content = json.dumps({
                "timestamp": entry.timestamp,
                "event_type": entry.event_type,
                "actor": entry.actor,
                "action": entry.action,
                "resource": entry.resource,
                "outcome": entry.outcome,
                "hostname": entry.hostname,
                "previous_hash": entry.previous_hash,
            }, sort_keys=True)
            expected_hash = _sha256(content)
            if entry.entry_hash != expected_hash:
                return {
                    "valid": False,
                    "entries_verified": entry.sequence - 1,
                    "broken_at": entry.sequence,
                    "message": f"Entry hash mismatch at sequence {entry.sequence}",
                }
            prev_hash = entry.entry_hash

        return {
            "valid": True,
            "entries_verified": len(self.entries),
            "broken_at": None,
        }

    def save(self, path: Optional[str] = None) -> str:
        """Save the audit trail to a JSON file."""
        save_path = path or self.trail_file
        if not save_path:
            save_path = f"audit_trail_{datetime.utcnow().strftime('%Y%m%d_%H%M%S')}.json"
        trail_data = {
            "audit_trail_version": "1.0",
            "generated_at": _timestamp(),
            "hostname": _get_hostname(),
            "entry_count": len(self.entries),
            "last_hash": self._last_hash,
            "entries": [e.to_dict() for e in self.entries],
        }
        with open(save_path, "w") as f:
            json.dump(trail_data, f, indent=2)
        return save_path

    def _load(self, path: str) -> None:
        """Load existing audit trail from file."""
        try:
            with open(path) as f:
                data = json.load(f)
            for e_data in data.get("entries", []):
                entry = AuditTrailEntry(
                    event_type=e_data.get("event_type", ""),
                    actor=e_data.get("actor", ""),
                    action=e_data.get("action", ""),
                    resource=e_data.get("resource", ""),
                    outcome=e_data.get("outcome", ""),
                    details=e_data.get("details", {}),
                    previous_hash=e_data.get("previous_hash", "0" * 64),
                )
                entry.timestamp = e_data.get("timestamp", "")
                entry.sequence = e_data.get("sequence")
                entry.entry_hash = e_data.get("entry_hash", "")
                self.entries.append(entry)
            if self.entries:
                self._sequence = self.entries[-1].sequence or 0
                self._last_hash = self.entries[-1].entry_hash
        except Exception:
            pass

    def render_table(self, limit: int = 20, color: bool = True) -> str:
        """Render a text table of recent audit trail entries."""
        _BOLD = "\033[1m" if color else ""
        _RESET = "\033[0m" if color else ""
        _GREEN = "\033[92m" if color else ""
        _RED = "\033[91m" if color else ""
        _YELLOW = "\033[33m" if color else ""

        lines = [f"\n{_BOLD}AUDIT TRAIL — Last {min(limit, len(self.entries))} entries{_RESET}"]
        lines.append("─" * 100)
        lines.append(f"{'Seq':>4} {'Timestamp':>24} {'Event Type':>20} {'Resource':>30} {'Outcome':>10}")
        lines.append("─" * 100)

        for entry in self.entries[-limit:]:
            outcome_color = (_GREEN if entry.outcome in ("SUCCESS", "PASS")
                             else _RED if entry.outcome in ("ERROR", "FAIL")
                             else _YELLOW)
            lines.append(
                f"{entry.sequence or '?':>4} {entry.timestamp:>24} "
                f"{entry.event_type:>20} {entry.resource[:28]:>30} "
                f"{outcome_color}{entry.outcome:>10}{_RESET}"
            )
        lines.append("─" * 100)
        lines.append(f"Total entries: {len(self.entries)}")
        return "\n".join(lines)

    def __len__(self) -> int:
        return len(self.entries)
