import socket
import threading
import unittest

from port_scanner import TOP_PORTS, parse_ports, scan_port


class ParsePortsTests(unittest.TestCase):
    def test_single_list_and_range(self):
        self.assertEqual(parse_ports("80,22,8000-8002"), [22, 80, 8000, 8001, 8002])

    def test_duplicates_and_reversed_range(self):
        self.assertEqual(parse_ports("443,443,25-23"), [23, 24, 25, 443])

    def test_top_preset(self):
        self.assertEqual(parse_ports("top"), TOP_PORTS)

    def test_out_of_range_rejected(self):
        with self.assertRaises(ValueError):
            parse_ports("0")
        with self.assertRaises(ValueError):
            parse_ports("65536")

    def test_garbage_rejected(self):
        with self.assertRaises(ValueError):
            parse_ports("abc")


class ScanPortTests(unittest.TestCase):
    def setUp(self):
        self.server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.server.bind(("127.0.0.1", 0))
        self.server.listen()
        self.port = self.server.getsockname()[1]
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _serve(self):
        try:
            conn, _ = self.server.accept()
            with conn:
                conn.sendall(b"SSH-2.0-TestServer\r\n")
        except OSError:
            pass

    def tearDown(self):
        self.server.close()

    def test_open_port_with_banner(self):
        result = scan_port("127.0.0.1", self.port, 1.0, banner=True)
        self.assertEqual(result.state, "open")
        self.assertEqual(result.banner, "SSH-2.0-TestServer")

    def test_closed_port(self):
        probe = socket.socket()
        probe.bind(("127.0.0.1", 0))
        free_port = probe.getsockname()[1]
        probe.close()
        result = scan_port("127.0.0.1", free_port, 1.0, banner=False)
        self.assertIn(result.state, {"closed", "filtered"})


if __name__ == "__main__":
    unittest.main()
