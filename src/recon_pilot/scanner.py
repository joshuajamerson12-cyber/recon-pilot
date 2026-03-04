"""Port scanner using stdlib socket."""
from __future__ import annotations

import socket
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass

COMMON_PORTS = [
    21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445,
    993, 995, 1433, 1521, 3306, 3389, 5432, 5900, 6379, 8080, 8443, 27017,
]

SERVICE_MAP = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
    80: "HTTP", 110: "POP3", 135: "RPC", 139: "NetBIOS", 143: "IMAP",
    443: "HTTPS", 445: "SMB", 993: "IMAPS", 995: "POP3S",
    1433: "MSSQL", 1521: "Oracle", 3306: "MySQL", 3389: "RDP",
    5432: "PostgreSQL", 5900: "VNC", 6379: "Redis", 8080: "HTTP-Alt",
    8443: "HTTPS-Alt", 27017: "MongoDB",
}


@dataclass
class PortResult:
    port: int
    state: str  # "open" or "closed"
    service: str


def scan_port(host: str, port: int, timeout: float = 1.0) -> PortResult:
    """Scan a single port on a host."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            result = s.connect_ex((host, port))
            state = "open" if result == 0 else "closed"
    except (socket.gaierror, OSError):
        state = "closed"
    return PortResult(port=port, state=state, service=SERVICE_MAP.get(port, "unknown"))


def scan_host(
    host: str,
    ports: list[int] | None = None,
    timeout: float = 1.0,
    workers: int = 20,
) -> list[PortResult]:
    """Scan multiple ports on a host concurrently."""
    ports = ports or COMMON_PORTS
    results = []
    with ThreadPoolExecutor(max_workers=workers) as executor:
        futures = {executor.submit(scan_port, host, p, timeout): p for p in ports}
        for future in as_completed(futures):
            results.append(future.result())
    return sorted(results, key=lambda r: r.port)
