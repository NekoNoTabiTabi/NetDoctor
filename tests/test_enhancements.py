"""Offline tests for the NetDoctor v3 enhancements."""
import subprocess
import tempfile
import threading
import unittest
from pathlib import Path
from types import SimpleNamespace
from datetime import datetime

from netdoctor import auth, admin_tools, firewall, hci, knowledge, map_layout, report
from netdoctor.discovery import Device


class AuthenticationTests(unittest.TestCase):
    def test_password_hash_uses_salt_and_verifies(self):
        salt1, digest1 = auth.hash_password("Correct-Horse-Battery-1")
        salt2, digest2 = auth.hash_password("Correct-Horse-Battery-1")
        self.assertNotEqual(salt1, salt2)
        self.assertNotEqual(digest1, digest2)
        self.assertTrue(auth.verify_password("Correct-Horse-Battery-1", salt1, digest1))

    def test_wrong_password_fails(self):
        salt, digest = auth.hash_password("Correct-Horse-Battery-1")
        self.assertFalse(auth.verify_password("incorrect-password", salt, digest))
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "users.json"
            auth.create_user("reader", "Correct-Horse-Battery-1", "Regular", path)
            with self.assertRaises(auth.AuthenticationError):
                auth.authenticate("reader", "incorrect-password", path)

    def test_default_admin_and_forced_password_change(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "users.json"
            temporary = auth.ensure_default_admin(path)
            self.assertTrue(temporary)
            user = auth.authenticate("admin", temporary, path)
            self.assertTrue(user["must_change_password"])
            auth.change_password("admin", "A-New-Strong-Password-2", path)
            user = auth.authenticate("admin", "A-New-Strong-Password-2", path)
            self.assertFalse(user["must_change_password"])
            self.assertNotIn("A-New-Strong-Password-2", path.read_text())
            auth.create_user("reader", "Temporary-Password-3", "Regular", path,
                             must_change_password=True)
            regular = auth.authenticate("reader", "Temporary-Password-3", path)
            self.assertEqual(regular["role"], "Regular")
            self.assertTrue(regular["must_change_password"])

    def test_permissions_are_role_agnostic_api(self):
        auth.set_current_user({"username": "reader", "role": "Regular"})
        self.assertFalse(auth.can("block_ip"))
        self.assertFalse(auth.can("continuous_ping"))
        auth.set_current_user({"username": "admin", "role": "Administrator"})
        self.assertTrue(auth.can("block_ip"))
        self.assertTrue(auth.can("traceroute"))
        self.assertFalse(auth.can("not_a_permission"))
        auth.set_current_user(None)


class MapLayoutTests(unittest.TestCase):
    def test_gateway_centre_and_device_positions_are_pure_geometry(self):
        layout = map_layout.layout_network_nodes(4, 800, 600)
        self.assertEqual(layout["gateway"], (400.0, 300.0))
        self.assertEqual(len(layout["devices"]), 4)
        self.assertTrue(all(0 <= x <= 800 and 0 <= y <= 600
                            for x, y in layout["devices"]))
        self.assertEqual(map_layout.layout_network_nodes(0, 800, 600)["devices"], [])


class ContinuousPingTests(unittest.TestCase):
    def test_replies_timeouts_counts_and_intermittent_detection(self):
        outputs = [
            "Reply from 192.0.2.1: bytes=32 time=10ms TTL=64",
            "Request timed out.",
            "Reply from 192.0.2.1: bytes=32 time=12ms TTL=64",
        ]
        calls = []
        stop = threading.Event()
        def fake_run(cmd, **kwargs):
            calls.append(cmd)
            return SimpleNamespace(stdout=outputs.pop(0), returncode=0)
        def sample(_latency, _label):
            if len(calls) == 3:
                stop.set()
        result = admin_tools.continuous_ping("192.0.2.1", stop, sample,
                                             interval_s=0, run_command=fake_run,
                                             system="Windows")
        self.assertEqual((result.sent, result.received, result.lost), (3, 2, 1))
        self.assertEqual((result.min_ms, result.max_ms), (10.0, 12.0))
        self.assertEqual(result.avg_ms, 11.0)
        self.assertTrue(result.intermittent)
        self.assertTrue(all(isinstance(c, list) for c in calls))

    def test_two_state_change_is_not_mislabelled_as_alternating(self):
        outputs = ["ttl=64 time=10 ms", "Request timed out.", "Request timed out."]
        stop = threading.Event()
        def fake_run(cmd, **kwargs):
            output = outputs.pop(0)
            return SimpleNamespace(stdout=output, returncode=0)
        def sample(_latency, _label):
            if not outputs:
                stop.set()
        result = admin_tools.continuous_ping("192.0.2.2", stop, sample, interval_s=0,
                                             run_command=fake_run, system="Linux")
        self.assertFalse(result.intermittent)


class TracerouteTests(unittest.TestCase):
    WINDOWS = """Tracing route to 192.0.2.1\n  1    <1 ms    1 ms    2 ms  192.168.1.1\n  2     *        *        *     Request timed out.\n"""
    LINUX = """traceroute to 192.0.2.1\n 1  192.168.1.1  0.50 ms  0.60 ms  0.70 ms\n 2  * * *\n"""
    MACOS = """traceroute to 192.0.2.1\n 1  192.168.1.1  1.10 ms  1.20 ms  1.30 ms\n 2  * * *\n"""

    def test_parse_windows_linux_and_macos_hops(self):
        win = admin_tools.parse_traceroute_output(self.WINDOWS)
        linux = admin_tools.parse_traceroute_output(self.LINUX)
        macos = admin_tools.parse_traceroute_output(self.MACOS)
        self.assertEqual([(x.hop, x.ip, x.ms) for x in win],
                         [(1, "192.168.1.1", "1.33"), (2, "*", "Timeout")])
        self.assertEqual([(x.hop, x.ip, x.ms) for x in linux],
                         [(1, "192.168.1.1", "0.60"), (2, "*", "Timeout")])
        self.assertEqual([(x.hop, x.ip, x.ms) for x in macos],
                         [(1, "192.168.1.1", "1.20"), (2, "*", "Timeout")])

    def test_platform_commands_are_argument_lists_and_ip_is_validated(self):
        self.assertEqual(admin_tools.build_traceroute_command("192.0.2.1", "Windows")[0], "tracert")
        self.assertEqual(admin_tools.build_traceroute_command("192.0.2.1", "Linux")[0], "traceroute")
        with self.assertRaises(ValueError):
            admin_tools.build_traceroute_command("192.0.2.1; whoami", "Windows")

    def test_runner_receives_an_argument_list_without_shell(self):
        calls = []
        def fake_run(cmd, **kwargs):
            calls.append((cmd, kwargs))
            return SimpleNamespace(stdout=self.LINUX, returncode=0)
        hops = admin_tools.run_traceroute("192.0.2.1", fake_run, system="Linux")
        self.assertEqual(len(hops), 2)
        self.assertIsInstance(calls[0][0], list)
        self.assertNotIn("shell", calls[0][1])


class FirewallTests(unittest.TestCase):
    def test_block_and_allow_use_prefixed_rules_and_audit(self):
        with tempfile.TemporaryDirectory() as tmp:
            audit = Path(tmp) / "audit.log"
            calls = []
            def fake_run(cmd, **kwargs):
                calls.append(cmd)
                return subprocess.CompletedProcess(cmd, 0, "ok", "")
            firewall.block_ip("192.0.2.5", "tester", gateway="192.0.2.1",
                              local_ip="192.0.2.10", system="Windows",
                              runner=fake_run, audit_path=audit)
            firewall.allow_ip("192.0.2.5", "tester", system="Windows",
                              runner=fake_run, audit_path=audit)
            self.assertEqual(len(calls), 4)
            self.assertTrue(all(cmd[0] == "netsh" for cmd in calls))
            self.assertTrue(all(any(arg.startswith("name=NetDoctor-") for arg in cmd)
                                for cmd in calls))
            text = audit.read_text()
            self.assertIn("tester\tBLOCK\t192.0.2.5", text)
            self.assertIn("tester\tALLOW\t192.0.2.5", text)

    def test_protected_addresses_and_non_windows_are_refused(self):
        with self.assertRaises(firewall.FirewallError):
            firewall.block_ip("192.0.2.1", "tester", gateway="192.0.2.1", system="Windows",
                              runner=lambda *a, **k: None)
        with self.assertRaises(firewall.FirewallUnavailableError):
            firewall.block_ip("192.0.2.5", "tester", system="Linux")

    def test_access_denied_explains_elevation(self):
        def denied(cmd, **kwargs):
            return subprocess.CompletedProcess(cmd, 5, "", "Access is denied")
        with self.assertRaisesRegex(firewall.FirewallError, "Restart NetDoctor as Administrator"):
            firewall.block_ip("192.0.2.5", "tester", system="Windows", runner=denied)

    def test_partial_block_rolls_back_first_rule(self):
        calls = []
        def fail_second_add(cmd, **kwargs):
            calls.append(cmd)
            if cmd[3] == "add" and sum(1 for c in calls if c[3] == "add") == 2:
                return subprocess.CompletedProcess(cmd, 5, "", "Access is denied")
            return subprocess.CompletedProcess(cmd, 0, "ok", "")
        with self.assertRaises(firewall.FirewallError):
            firewall.block_ip("192.0.2.8", "tester", system="Windows", runner=fail_second_add)
        self.assertEqual(calls[-1][3], "delete")
        self.assertIn("name=NetDoctor-Block-192.0.2.8-In", calls[-1])

    def test_own_ip_is_protected(self):
        with self.assertRaisesRegex(firewall.FirewallError, "own IP"):
            firewall.block_ip("192.0.2.10", "tester", local_ip="192.0.2.10",
                              system="Windows", runner=lambda *a, **k: None)


class PdfReportTests(unittest.TestCase):
    def test_pdf_created_and_non_empty(self):
        with tempfile.TemporaryDirectory() as tmp:
            session = SimpleNamespace(
                devices=[Device("192.0.2.2", hostname="test-device", via="ICMP")],
                scanned_at=datetime(2026, 12, 4, 10, 0), local_ip="192.0.2.10",
                network="192.0.2.0/24", gateway="192.0.2.1", stats=[],
                open_ports={}, health=None, diagnosis=None, recommendations=[],
                unknown_devices=None)
            path = report.save_pdf(session, Path(tmp) / "report.pdf")
            self.assertTrue(path.exists())
            self.assertGreater(path.stat().st_size, 0)


class PrintDispatchTests(unittest.TestCase):
    def test_linux_print_uses_default_printer_command(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "report.pdf"
            path.write_bytes(b"%PDF-test")
            with unittest.mock.patch("platform.system", return_value="Linux"), \
                 unittest.mock.patch("subprocess.run") as run:
                report.print_report(path)
            self.assertEqual(run.call_args.args[0], ["lp", str(path.resolve())])
            self.assertTrue(run.call_args.kwargs["check"])


class KnowledgeTests(unittest.TestCase):
    def test_retrieval_and_no_match(self):
        self.assertIn("PBKDF2-HMAC", knowledge.retrieve_answer("How are passwords stored with PBKDF2?"))
        self.assertIn("ipaddress", knowledge.retrieve_answer("traceroute"))
        self.assertEqual(knowledge.retrieve_answer("What is the colour of the moon on Mars?"),
                         "I don't have that in our notes.")


class HciTests(unittest.TestCase):
    def test_documented_text_pairs_meet_wcag_aa(self):
        ratios = {name: hci.contrast_ratio(fg, bg)
                  for name, (fg, bg) in hci.CONTRAST_PAIRS.items()}
        self.assertTrue(ratios)
        for name, ratio in ratios.items():
            with self.subTest(pair=name):
                self.assertGreaterEqual(ratio, 4.5)


if __name__ == "__main__":
    unittest.main()
