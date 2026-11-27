import socket
import threading
import unittest

from scanner import PortStatus, parse_ports, scan_host, scan_port


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


class ParsePortsTests(unittest.TestCase):
    def test_single_ports_and_ranges(self) -> None:
        self.assertEqual(parse_ports("22,80,443"), [22, 80, 443])
        self.assertEqual(parse_ports("80,8000-8002"), [80, 8000, 8001, 8002])
        self.assertEqual(parse_ports(port_range="10-12"), [10, 11, 12])
        self.assertEqual(parse_ports(None, "10-12"), [10, 11, 12])

    def test_de_duplicates_and_sorts(self) -> None:
        self.assertEqual(parse_ports("443,80,443,1-2"), [1, 2, 80, 443])

    def test_default_common_ports(self) -> None:
        ports = parse_ports()
        self.assertIn(80, ports)
        self.assertGreater(len(ports), 1)

    def test_invalid_input(self) -> None:
        for bad in ("0", "70000", "100-50", "abc", "80,,443", "80-abc"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                parse_ports(bad)
        with self.assertRaises(ValueError):
            parse_ports("80", "1-10")


class ScanTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        cls.listener.bind(("127.0.0.1", 0))
        cls.listener.listen(16)
        cls.open_port = cls.listener.getsockname()[1]
        cls.closed_port = _free_port()
        cls.acceptor = threading.Thread(target=cls._accept_loop, daemon=True)
        cls.acceptor.start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.listener.close()

    @classmethod
    def _accept_loop(cls) -> None:
        while True:
            try:
                connection, _ = cls.listener.accept()
            except OSError:
                return
            connection.close()

    def test_scan_port_open(self) -> None:
        result = scan_port("127.0.0.1", self.open_port, timeout=0.5)
        self.assertEqual(result.status, PortStatus.OPEN)

    def test_scan_port_closed(self) -> None:
        result = scan_port("127.0.0.1", self.closed_port, timeout=0.5)
        self.assertEqual(result.status, PortStatus.CLOSED)

    def test_scan_host_summary(self) -> None:
        summary = scan_host(
            "127.0.0.1",
            [self.open_port, self.closed_port],
            timeout=0.5,
            max_workers=2,
        )
        self.assertEqual(summary.total, 2)
        self.assertEqual(summary.scanned, 2)
        self.assertEqual(summary.open_ports, [self.open_port])
        self.assertEqual(summary.closed, 1)
        self.assertEqual(summary.ip, "127.0.0.1")

    def test_invalid_arguments(self) -> None:
        with self.assertRaises(ValueError):
            scan_host("127.0.0.1", [80], timeout=0)
        with self.assertRaises(ValueError):
            scan_host("127.0.0.1", [80], max_workers=0)


if __name__ == "__main__":
    unittest.main()
