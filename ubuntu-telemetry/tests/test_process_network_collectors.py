import unittest
from unittest.mock import patch
import os
import shutil
import tempfile
from collectors.process_collector import ProcessCollector
from collectors.network_collector import NetworkCollector

class TestProcessAndNetworkCollectors(unittest.TestCase):
    def setUp(self):
        self.test_dir = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.test_dir, ignore_errors=True)

    def test_process_sanitizer(self):
        raw_cmd = "myapp --user admin --password secret123 --host localhost"
        sanitized = ProcessCollector.sanitize_cmdline(raw_cmd)
        self.assertNotIn("secret123", sanitized)
        self.assertIn("[REDACTED]", sanitized)

    def test_process_collector_from_mock_proc(self):
        proc_dir = os.path.join(self.test_dir, "proc")
        pid_dir = os.path.join(proc_dir, "1234")
        os.makedirs(pid_dir, exist_ok=True)

        with open(os.path.join(pid_dir, "cmdline"), "wb") as f:
            f.write(b"/usr/bin/sshd\x00-D\x00")

        with open(os.path.join(pid_dir, "status"), "w", encoding="utf-8") as f:
            f.write("Name:\tsshd\nState:\tS (sleeping)\n")

        collector = ProcessCollector()
        procs = collector.collect_processes(proc_dir=proc_dir)
        self.assertEqual(len(procs), 1)
        self.assertEqual(procs[0]["pid"], 1234)
        self.assertEqual(procs[0]["name"], "sshd")
        self.assertIn("/usr/bin/sshd -D", procs[0]["cmdline"])

    def test_process_sanitizer_extended_formats(self):
        # Test space and '=' separators across flags
        cases = [
            ("app --password=secretPass1", "secretPass1"),
            ("app --token=ghp_secretTokenVal", "ghp_secretTokenVal"),
            ("app --api-key=myApiKey123", "myApiKey123"),
            ("app -p=quickPass", "quickPass"),
            ("app -p superSecret", "superSecret"),
            ("app --auth=bearerXYZ", "bearerXYZ")
        ]
        for raw, secret in cases:
            sanitized = ProcessCollector.sanitize_cmdline(raw)
            self.assertNotIn(secret, sanitized, f"Secret leaked in: {raw}")
            self.assertIn("[REDACTED]", sanitized)

    def test_network_collector_from_mock_proc_net_tcp(self):
        mock_tcp = os.path.join(self.test_dir, "tcp")
        content = (
            "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
            "   0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 12345 1\n"
            "   1: 0100007F:1F90 0100007F:D431 01 00000000:00000000 00:00000000 00000000  1000        0 54321 1\n"
        )
        with open(mock_tcp, "w", encoding="utf-8") as f:
            f.write(content)

        collector = NetworkCollector()
        sockets = collector.collect_sockets(tcp_paths=[mock_tcp])
        self.assertEqual(len(sockets), 2)
        # Port 0x16 = 22, State 0A = LISTEN
        self.assertEqual(sockets[0]["local_port"], 22)
        self.assertEqual(sockets[0]["state"], "LISTEN")
        # Port 0x1F90 = 8080, State 01 = ESTABLISHED
        self.assertEqual(sockets[1]["state"], "ESTABLISHED")

    def test_network_collector_ipv6_parsing(self):
        # Test IPv6 hex parsing in NetworkCollector
        # IPv6 ::1 (loopback) in Linux /proc/net/tcp6 is 00000000000000000000000001000000
        hex_loopback_v6 = "00000000000000000000000001000000:0016"
        ip, port = NetworkCollector._hex_to_ip_port(hex_loopback_v6)
        self.assertEqual(ip, "::1")
        self.assertEqual(port, 22)

        # IPv6 :: (any)
        hex_any_v6 = "00000000000000000000000000000000:1F90"
        ip_any, port_any = NetworkCollector._hex_to_ip_port(hex_any_v6)
        self.assertEqual(ip_any, "::")
        self.assertEqual(port_any, 8080)

    def _make_fake_proc_pid(self, proc_dir, pid, comm, uid, fds=None):
        pid_dir = os.path.join(proc_dir, str(pid))
        fd_dir = os.path.join(pid_dir, "fd")
        os.makedirs(fd_dir, exist_ok=True)
        with open(os.path.join(pid_dir, "comm"), "w", encoding="utf-8") as f:
            f.write(f"{comm}\n")
        if uid is not None:
            with open(os.path.join(pid_dir, "status"), "w", encoding="utf-8") as f:
                f.write(f"Name:\t{comm}\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\n")
        for fd in (fds or []):
            with open(os.path.join(fd_dir, str(fd)), "w", encoding="utf-8") as f:
                f.write("placeholder")

    def test_network_same_user_socket_resolution(self):
        proc_dir = os.path.join(self.test_dir, "proc")
        self._make_fake_proc_pid(proc_dir, 7073, "python3", 1000, fds=[3])
        tcp_file = os.path.join(self.test_dir, "tcp")
        with open(tcp_file, "w", encoding="utf-8") as f:
            f.write(
                "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
                "   0: 00000000:115C 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 42044 1\n"
            )

        def fake_readlink(path):
            if path.endswith(os.path.join("7073", "fd", "3")):
                return "socket:[42044]"
            raise OSError("not a socket")

        with patch("collectors.network_collector.os.readlink", side_effect=fake_readlink):
            sockets = NetworkCollector().collect_sockets(tcp_paths=[tcp_file], proc_dir=proc_dir)

        self.assertEqual(len(sockets), 1)
        self.assertEqual(sockets[0]["pid"], 7073)
        self.assertEqual(sockets[0]["process_name"], "python3")
        self.assertEqual(sockets[0]["process_visibility"], "resolved")

    def test_network_unrelated_permission_error_does_not_taint_other_uid(self):
        proc_dir = os.path.join(self.test_dir, "proc")
        self._make_fake_proc_pid(proc_dir, 100, "sshd", 0, fds=[3])
        tcp_file = os.path.join(self.test_dir, "tcp")
        with open(tcp_file, "w", encoding="utf-8") as f:
            f.write(
                "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
                "   0: 00000000:115C 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 42044 1\n"
            )
        orig_listdir = os.listdir

        def selective_denied(path):
            if os.path.normpath(path).endswith(os.path.join("100", "fd")):
                raise PermissionError("Permission denied")
            return orig_listdir(path)

        with patch("collectors.network_collector.os.listdir", side_effect=selective_denied):
            sockets = NetworkCollector().collect_sockets(tcp_paths=[tcp_file], proc_dir=proc_dir)

        self.assertEqual(len(sockets), 1)
        self.assertIsNone(sockets[0]["pid"])
        self.assertEqual(sockets[0]["process_visibility"], "unmatched")

    def test_network_exited_process_race_and_missing_descriptor(self):
        proc_dir = os.path.join(self.test_dir, "proc")
        self._make_fake_proc_pid(proc_dir, 200, "ephemeral", 1000, fds=[4])
        tcp_file = os.path.join(self.test_dir, "tcp")
        with open(tcp_file, "w", encoding="utf-8") as f:
            f.write(
                "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
                "   0: 00000000:115C 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 55555 1\n"
            )

        def exited_readlink(path):
            raise FileNotFoundError("No such file or directory")

        with patch("collectors.network_collector.os.readlink", side_effect=exited_readlink):
            sockets = NetworkCollector().collect_sockets(tcp_paths=[tcp_file], proc_dir=proc_dir)

        self.assertEqual(len(sockets), 1)
        self.assertIsNone(sockets[0]["pid"])
        self.assertEqual(sockets[0]["process_visibility"], "unmatched")

    def test_network_restricted_descriptor_same_uid(self):
        proc_dir = os.path.join(self.test_dir, "proc")
        self._make_fake_proc_pid(proc_dir, 300, "python3", 1000, fds=[5])
        tcp_file = os.path.join(self.test_dir, "tcp")
        with open(tcp_file, "w", encoding="utf-8") as f:
            f.write(
                "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
                "   0: 00000000:115C 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 66666 1\n"
            )

        with patch("collectors.network_collector.os.readlink", side_effect=PermissionError("denied")):
            sockets = NetworkCollector().collect_sockets(tcp_paths=[tcp_file], proc_dir=proc_dir)

        self.assertEqual(len(sockets), 1)
        self.assertIsNone(sockets[0]["pid"])
        self.assertEqual(sockets[0]["process_visibility"], "unavailable_permission_denied")

    def test_network_shared_inode_is_ambiguous(self):
        proc_dir = os.path.join(self.test_dir, "proc")
        self._make_fake_proc_pid(proc_dir, 400, "parent", 1000, fds=[3])
        self._make_fake_proc_pid(proc_dir, 401, "child", 1000, fds=[3])
        tcp_file = os.path.join(self.test_dir, "tcp")
        with open(tcp_file, "w", encoding="utf-8") as f:
            f.write(
                "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
                "   0: 00000000:115C 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 77777 1\n"
            )

        def shared_readlink(path):
            if path.endswith(os.path.join("400", "fd", "3")) or path.endswith(os.path.join("401", "fd", "3")):
                return "socket:[77777]"
            raise OSError("not a socket")

        with patch("collectors.network_collector.os.readlink", side_effect=shared_readlink):
            sockets = NetworkCollector().collect_sockets(tcp_paths=[tcp_file], proc_dir=proc_dir)

        self.assertEqual(len(sockets), 1)
        self.assertIsNone(sockets[0]["pid"])
        self.assertIsNone(sockets[0]["process_name"])
        self.assertEqual(sockets[0]["process_visibility"], "ambiguous_shared_inode")

    def test_network_ipv4_and_ipv6_single_scan(self):
        proc_dir = os.path.join(self.test_dir, "proc")
        self._make_fake_proc_pid(proc_dir, 500, "py4", 1000, fds=[3])
        self._make_fake_proc_pid(proc_dir, 501, "py6", 1000, fds=[4])
        tcp4 = os.path.join(self.test_dir, "tcp")
        tcp6 = os.path.join(self.test_dir, "tcp6")
        with open(tcp4, "w", encoding="utf-8") as f:
            f.write(
                "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
                "   0: 0100007F:115C 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 88881 1\n"
            )
        with open(tcp6, "w", encoding="utf-8") as f:
            f.write(
                "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
                "   0: 00000000000000000000000001000000:115D 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 88882 1\n"
            )

        def v4v6_readlink(path):
            if path.endswith(os.path.join("500", "fd", "3")):
                return "socket:[88881]"
            if path.endswith(os.path.join("501", "fd", "4")):
                return "socket:[88882]"
            raise OSError("not a socket")

        with patch("collectors.network_collector.os.readlink", side_effect=v4v6_readlink):
            with patch.object(
                NetworkCollector,
                "_scan_proc_socket_inodes",
                wraps=NetworkCollector._scan_proc_socket_inodes,
            ) as scan_spy:
                sockets = NetworkCollector().collect_sockets(tcp_paths=[tcp4, tcp6], proc_dir=proc_dir)
                self.assertEqual(scan_spy.call_count, 1)

        self.assertEqual(len(sockets), 2)
        self.assertEqual((sockets[0]["protocol"], sockets[0]["pid"], sockets[0]["process_visibility"]), ("tcp", 500, "resolved"))
        self.assertEqual((sockets[1]["protocol"], sockets[1]["local_ip"], sockets[1]["pid"], sockets[1]["process_visibility"]), ("tcp6", "::1", 501, "resolved"))

    def test_network_empty_or_malformed_proc_data(self):
        proc_dir = os.path.join(self.test_dir, "proc")
        os.makedirs(proc_dir, exist_ok=True)
        with open(os.path.join(proc_dir, "not_a_pid"), "w", encoding="utf-8") as f:
            f.write("junk")
        bad_pid = os.path.join(proc_dir, "999")
        os.makedirs(bad_pid, exist_ok=True)
        with open(os.path.join(bad_pid, "status"), "w", encoding="utf-8") as f:
            f.write("Uid:\tnot_an_int\n")

        tcp_file = os.path.join(self.test_dir, "tcp")
        with open(tcp_file, "w", encoding="utf-8") as f:
            f.write(
                "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
                "   malformed short\n"
                "   0: 00000000:115C 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 99999 1\n"
            )
        sockets = NetworkCollector().collect_sockets(tcp_paths=[tcp_file], proc_dir=proc_dir)
        self.assertEqual(len(sockets), 1)
        self.assertEqual(sockets[0]["process_visibility"], "unmatched")

if __name__ == "__main__":
    unittest.main()
