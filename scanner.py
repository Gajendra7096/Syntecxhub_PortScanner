import errno
import socket
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from enum import Enum
from logger_config import get_logger

logger = get_logger()

COMMON_PORTS = (
    21, 22, 23, 25, 53, 80, 110, 143, 443, 445,
    587, 993, 995, 1433, 3306, 3389, 5432, 5900, 6379, 8080,
)


class ScanError(Exception):
    pass


class PortStatus(str, Enum):
    OPEN = "OPEN"
    CLOSED = "CLOSED"
    TIMEOUT = "TIMEOUT"
    ERROR = "ERROR"


class ScanResult:
    def __init__(self, host, port, status, ip="", detail=""):
        self.host = host
        self.port = port
        self.status = status
        self.ip = ip
        self.detail = detail


class ScanSummary:
    def __init__(self, host, ip, total):
        self.host = host
        self.ip = ip
        self.total = total
        self.open_ports = []
        self.closed = 0
        self.timeouts = 0
        self.errors = 0
        self.duration = 0.0

    @property
    def scanned(self):
        return len(self.open_ports) + self.closed + self.timeouts + self.errors

    def add(self, result):
        if result.status == PortStatus.OPEN:
            self.open_ports.append(result.port)
            logger.info("OPEN    %s:%s", result.host, result.port)
        elif result.status == PortStatus.CLOSED:
            self.closed += 1
            logger.info("CLOSED  %s:%s", result.host, result.port)
        elif result.status == PortStatus.TIMEOUT:
            self.timeouts += 1
            logger.warning("TIMEOUT %s:%s", result.host, result.port)
        else:
            self.errors += 1
            logger.error("ERROR   %s:%s - %s", result.host, result.port, result.detail)


def resolve_host(host):
    host = host.strip()
    if not host:
        raise ScanError("Host must not be empty.")

    try:
        return socket.gethostbyname(host)
    except (socket.gaierror, UnicodeError) as exc:
        raise ScanError("Could not resolve host '{}': {}".format(host, exc))


def scan_port(host, port, timeout=1.0, ip=""):
    target = ip or host

    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        error_number = sock.connect_ex((target, port))
        sock.close()
    except socket.timeout:
        return ScanResult(host, port, PortStatus.TIMEOUT, ip, "connection timed out")
    except OSError as exc:
        return ScanResult(host, port, PortStatus.ERROR, ip, str(exc))

    if error_number == 0:
        return ScanResult(host, port, PortStatus.OPEN, ip)

    timeout_numbers = {110}
    if hasattr(errno, "WSAETIMEDOUT"):
        timeout_numbers.add(errno.WSAETIMEDOUT)
    if hasattr(errno, "ETIMEDOUT"):
        timeout_numbers.add(errno.ETIMEDOUT)

    if error_number in timeout_numbers:
        return ScanResult(host, port, PortStatus.TIMEOUT, ip, "errno {}".format(error_number))

    return ScanResult(host, port, PortStatus.CLOSED, ip, "errno {}".format(error_number))


def check_port(port):
    if port < 1 or port > 65535:
        raise ValueError("Port {} is outside the valid range 1-65535.".format(port))
    return port


def expand_port_range(text):
    text = text.strip()
    if not text:
        raise ValueError("Empty port token.")

    if "-" in text:
        parts = text.split("-", 1)
        try:
            start = int(parts[0])
            end = int(parts[1])
        except ValueError:
            raise ValueError("Invalid port range '{}'.".format(text))

        check_port(start)
        check_port(end)
        if start > end:
            raise ValueError("Invalid port range '{}': start is greater than end.".format(text))
        return list(range(start, end + 1))

    try:
        port = int(text)
    except ValueError:
        raise ValueError("Invalid port '{}'.".format(text))

    return [check_port(port)]


def parse_ports(ports=None, port_range=None):
    if ports and port_range:
        raise ValueError("Use either --ports or --range, not both.")

    if port_range:
        values = expand_port_range(port_range)
    elif ports:
        values = []
        for item in ports.split(","):
            values.extend(expand_port_range(item))
    else:
        values = list(COMMON_PORTS)

    return sorted(set(values))


def scan_host(host, ports, timeout=1.0, max_workers=50, verbose=False):
    if timeout <= 0:
        raise ValueError("Timeout must be greater than 0.")
    if max_workers < 1:
        raise ValueError("Thread count must be at least 1.")

    port_list = list(ports)
    if not port_list:
        raise ValueError("No ports to scan.")

    ip = resolve_host(host)
    workers = min(max_workers, len(port_list))
    logger.debug("Resolved %s -> %s", host, ip)
    logger.debug("Scanning %d port(s)", len(port_list))

    summary = ScanSummary(host, ip, len(port_list))
    start_time = time.perf_counter()

    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = [pool.submit(scan_port, host, port, timeout, ip) for port in port_list]
        for future in as_completed(futures):
            summary.add(future.result())

    summary.duration = time.perf_counter() - start_time
    return summary
