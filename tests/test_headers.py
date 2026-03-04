from recon_pilot.headers import SECURITY_HEADERS


def test_security_headers_list():
    assert "Strict-Transport-Security" in SECURITY_HEADERS
    assert len(SECURITY_HEADERS) >= 5
