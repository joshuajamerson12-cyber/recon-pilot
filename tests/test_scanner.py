from recon_pilot.scanner import PortResult, SERVICE_MAP, scan_port


def test_port_result():
    r = PortResult(port=80, state="open", service="HTTP")
    assert r.port == 80
    assert r.state == "open"


def test_service_map():
    assert SERVICE_MAP[22] == "SSH"
    assert SERVICE_MAP[443] == "HTTPS"


def test_scan_closed_port():
    result = scan_port("127.0.0.1", 1, timeout=0.1)
    assert result.state == "closed"
