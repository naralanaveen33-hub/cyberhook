"""URL validation and the SSRF guard. These are the security boundary."""
import pytest

from app.core.errors import ScanRejected
from app.services.url_scanner.validator import is_blocked_ip, normalise


class TestNormalisation:
    def test_lowercases_and_canonicalises(self):
        n = normalise("HTTP://Secure-Login.Example-Bank.TK/verify?a=1")
        assert n.host == "secure-login.example-bank.tk"
        assert n.normalised == "http://secure-login.example-bank.tk/verify?a=1"

    def test_bare_host_gets_scheme(self):
        assert normalise("example.com").normalised == "http://example.com/"

    def test_credentials_are_stripped_not_forwarded(self):
        n = normalise("http://user:secret@evil.example/x")
        assert n.has_at_symbol is True
        assert "user" not in n.normalised and "secret" not in n.normalised

    def test_ipv6_literal_is_bracketed(self):
        n = normalise("http://[2606:4700::1111]/x")
        assert n.host == "2606:4700::1111"
        assert n.is_ip_literal is True

    def test_punycode_is_flagged(self):
        n = normalise("http://xn--80ak6aa92e.com/")
        assert n.has_punycode is True


class TestRejection:
    @pytest.mark.parametrize("url", [
        "ftp://example.com",
        "javascript:alert(1)",
        "file:///etc/passwd",
        "data:text/html,<script>",
    ])
    def test_scheme_allowlist(self, url):
        with pytest.raises(ScanRejected) as exc:
            normalise(url)
        assert exc.value.errors[0]["code"] == "SCHEME_NOT_ALLOWED"

    def test_empty_input(self):
        with pytest.raises(ScanRejected):
            normalise("   ")

    def test_control_characters(self):
        with pytest.raises(ScanRejected):
            normalise("http://example.com/\x00evil")

    def test_oversized_url(self):
        with pytest.raises(ScanRejected):
            normalise("http://example.com/" + "a" * 4000)

    def test_single_label_host(self):
        with pytest.raises(ScanRejected):
            normalise("http://localhost/admin")


class TestSsrfGuard:
    @pytest.mark.parametrize("ip,reason", [
        ("127.0.0.1", "loopback"),
        ("192.168.1.5", "private/RFC1918"),
        ("10.0.0.1", "private/RFC1918"),
        ("172.16.5.5", "private/RFC1918"),
        ("169.254.169.254", "link-local"),
        ("0.0.0.0", "unspecified"),
        ("224.0.0.1", "multicast"),
    ])
    def test_perimeter_addresses_blocked(self, ip, reason):
        assert is_blocked_ip(ip) is not None

    def test_cloud_metadata_endpoint_blocked(self):
        # The single most common SSRF target.
        assert is_blocked_ip("169.254.169.254") is not None

    def test_ipv6_loopback_and_ula_blocked(self):
        assert is_blocked_ip("::1") is not None
        assert is_blocked_ip("fd00::1") is not None

    def test_public_address_allowed(self):
        assert is_blocked_ip("93.184.216.34") is None
