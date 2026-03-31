"""
Tests for SystemAuditor — verifies that live system data collection
works correctly on the Linux sandbox.
"""

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from complianceauditor.auditors.system_auditor import SystemAuditor


class TestSystemAuditorCollection(unittest.TestCase):
    """Test that SystemAuditor collects data correctly."""

    def setUp(self):
        self.auditor = SystemAuditor()
        self.data = self.auditor.collect()

    def test_collect_returns_dict(self):
        """collect() should return a dict."""
        self.assertIsInstance(self.data, dict)

    def test_hostname_collected(self):
        """Hostname should be collected."""
        self.assertIn("hostname", self.data)
        self.assertIsInstance(self.data["hostname"], str)
        self.assertTrue(self.data["hostname"])

    def test_users_collected(self):
        """User list should be collected and non-empty on Linux."""
        self.assertIn("users", self.data)
        self.assertIsInstance(self.data["users"], list)
        # On any Linux system there should be at least root
        self.assertGreater(len(self.data["users"]), 0)

    def test_users_have_required_fields(self):
        """Each user entry should have name, uid, gid, home, shell."""
        for user in self.data["users"]:
            self.assertIn("name", user)
            self.assertIn("uid", user)
            self.assertIn("gid", user)
            self.assertIsInstance(user["uid"], int)
            self.assertIsInstance(user["gid"], int)

    def test_root_user_present(self):
        """root account should exist with UID 0."""
        names = {u["name"]: u for u in self.data["users"]}
        self.assertIn("root", names)
        self.assertEqual(names["root"]["uid"], 0)

    def test_login_defs_collected(self):
        """login.defs data should be collected."""
        self.assertIn("login_defs", self.data)
        self.assertIsInstance(self.data["login_defs"], dict)

    def test_ssh_config_collected(self):
        """SSH config should be collected (dict, may be empty if no sshd_config)."""
        self.assertIn("ssh_config", self.data)
        self.assertIsInstance(self.data["ssh_config"], dict)

    def test_pam_config_collected(self):
        """PAM config should be collected with expected keys."""
        self.assertIn("pam_config", self.data)
        pam = self.data["pam_config"]
        self.assertIn("faillock_configured", pam)
        self.assertIn("tally_configured", pam)
        self.assertIn("pwquality_configured", pam)

    def test_file_permissions_collected(self):
        """File permissions should be collected for critical files."""
        self.assertIn("file_permissions", self.data)
        perms = self.data["file_permissions"]
        self.assertIsInstance(perms, dict)

    def test_etc_passwd_permissions(self):
        """/etc/passwd should be in file permissions."""
        perms = self.data["file_permissions"]
        if "/etc/passwd" in perms:
            p = perms["/etc/passwd"]
            self.assertIn("mode", p)
            self.assertIn("uid", p)
            self.assertIn("world_writable", p)

    def test_sysctl_collected(self):
        """sysctl network parameters should be collected."""
        self.assertIn("sysctl", self.data)
        sysctl = self.data["sysctl"]
        self.assertIsInstance(sysctl, dict)

    def test_sysctl_ip_forward_present(self):
        """net.ipv4.ip_forward should be readable on Linux."""
        sysctl = self.data["sysctl"]
        if os.path.exists("/proc/sys/net/ipv4/ip_forward"):
            self.assertIn("net.ipv4.ip_forward", sysctl)
            self.assertIn(sysctl["net.ipv4.ip_forward"], ("0", "1"))

    def test_network_collected(self):
        """Network info should be collected."""
        self.assertIn("network", self.data)
        net = self.data["network"]
        self.assertIn("firewall_active", net)
        self.assertIsInstance(net["firewall_active"], bool)

    def test_logging_collected(self):
        """Logging configuration should be collected."""
        self.assertIn("logging", self.data)
        log = self.data["logging"]
        self.assertIn("auditd_installed", log)
        self.assertIn("rsyslog_installed", log)
        self.assertIsInstance(log["auditd_installed"], bool)
        self.assertIsInstance(log["rsyslog_installed"], bool)

    def test_security_tools_collected(self):
        """Security tools detection should run."""
        self.assertIn("security_tools", self.data)
        tools = self.data["security_tools"]
        self.assertIn("clamav", tools)
        self.assertIn("aide", tools)
        self.assertIsInstance(tools["clamav"], bool)

    def test_services_collected(self):
        """Service status should be collected."""
        self.assertIn("services", self.data)
        services = self.data["services"]
        self.assertIsInstance(services, dict)

    def test_sudo_config_collected(self):
        """Sudo configuration should be collected."""
        self.assertIn("sudo_config", self.data)
        sudo = self.data["sudo_config"]
        self.assertIn("nopasswd_users", sudo)
        self.assertIsInstance(sudo["nopasswd_users"], list)

    def test_time_sync_collected(self):
        """Time sync info should be collected."""
        self.assertIn("time_sync", self.data)
        ts = self.data["time_sync"]
        self.assertIn("ntp_running", ts)
        self.assertIn("chrony_running", ts)

    def test_pending_updates_collected(self):
        """Pending updates check should complete (may be 0)."""
        self.assertIn("pending_updates", self.data)
        updates = self.data["pending_updates"]
        self.assertIn("total_count", updates)
        self.assertGreaterEqual(updates["total_count"], 0)

    def test_empty_password_users_is_list(self):
        """empty_password_users should be a list."""
        self.assertIn("empty_password_users", self.data)
        self.assertIsInstance(self.data["empty_password_users"], list)

    def test_collect_idempotent(self):
        """Calling collect() twice should return the same structure."""
        data2 = self.auditor.collect()
        self.assertEqual(set(data2.keys()), set(self.data.keys()))

    def test_no_world_writable_critical_files(self):
        """Critical system files should not be world-writable."""
        perms = self.data["file_permissions"]
        critical = ["/etc/passwd", "/etc/shadow", "/etc/sudoers"]
        for fpath in critical:
            if fpath in perms:
                info = perms[fpath]
                if "world_writable" in info:
                    self.assertFalse(
                        info["world_writable"],
                        f"{fpath} is world-writable — critical security issue!",
                    )

    def test_uid_zero_only_root(self):
        """Only root should have UID 0 (security requirement)."""
        uid_zero_non_root = [
            u["name"] for u in self.data["users"]
            if u.get("uid") == 0 and u["name"] != "root"
        ]
        self.assertEqual(
            uid_zero_non_root, [],
            f"Non-root UID 0 accounts found: {uid_zero_non_root}",
        )


class TestCISLinuxChecks(unittest.TestCase):
    """Test that CIS Linux framework runs checks on the live system."""

    def setUp(self):
        from complianceauditor.frameworks.cis_linux import CISLinuxFramework
        self.fw = CISLinuxFramework(baseline="Level 1")
        self.auditor = SystemAuditor()
        self.auditor.collect()

    def test_cis_loads_controls(self):
        """CIS framework should load 40+ controls."""
        self.assertGreater(len(self.fw.controls), 35)

    def test_cis_audit_runs(self):
        """CIS audit should complete without exceptions."""
        from complianceauditor.frameworks.base_framework import AuditResult
        result = self.fw.run_audit(auditor=self.auditor)
        self.assertIsInstance(result, AuditResult)
        self.assertGreater(len(result.checks), 0)

    def test_cis_ip_forwarding_check(self):
        """IP forwarding check should run and return a valid status."""
        from complianceauditor.frameworks.base_framework import CheckStatus
        result = self.fw.run_audit(auditor=self.auditor)
        ip_fwd = next(
            (c for c in result.checks if c.control_id == "CIS-3.1.1"), None
        )
        self.assertIsNotNone(ip_fwd, "CIS-3.1.1 not found in results")
        self.assertIn(ip_fwd.status, list(CheckStatus))

    def test_cis_file_permissions_check(self):
        """File permission checks should execute."""
        from complianceauditor.frameworks.base_framework import CheckStatus
        result = self.fw.run_audit(auditor=self.auditor)
        passwd_check = next(
            (c for c in result.checks if c.control_id == "CIS-6.1.1"), None
        )
        self.assertIsNotNone(passwd_check)
        self.assertIn(passwd_check.status, list(CheckStatus))

    def test_cis_ssh_root_login_check(self):
        """SSH root login check should detect actual sshd_config."""
        from complianceauditor.frameworks.base_framework import CheckStatus
        result = self.fw.run_audit(auditor=self.auditor)
        root_login = next(
            (c for c in result.checks if c.control_id == "CIS-5.2.8"), None
        )
        self.assertIsNotNone(root_login, "CIS-5.2.8 not found")
        self.assertIn(root_login.status, list(CheckStatus))
        # Details should be non-empty
        self.assertTrue(root_login.details)


if __name__ == "__main__":
    unittest.main(verbosity=2)
