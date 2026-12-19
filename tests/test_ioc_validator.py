
import pytest

from app.services.ioc_validator import validate_ioc


@pytest.mark.parametrize("value,ioc_type", [
    ("192.0.2.10", "IPv4"),
    ("example.com", "domain"),
    ("https://example.com", "URL"),
    ("a" * 32, "FileHash-MD5"),
    ("a" * 40, "FileHash-SHA1"),
    ("a" * 64, "FileHash-SHA256"),
    ("CVE-2024-12345", "CVE"),
])
def test_valid_iocs(value, ioc_type):
    assert validate_ioc(value, ioc_type) is True


@pytest.mark.parametrize("value,ioc_type", [
    ("999.999.999.999", "IPv4"),
    ("invalid_domain", "domain"),
    ("not-a-url", "URL"),
    ("12345", "FileHash-SHA256"),
    ("CVE-INVALID", "CVE"),
])
def test_invalid_iocs(value, ioc_type):
    assert validate_ioc(value, ioc_type) is False


def test_unsupported_ioc_type():
    assert validate_ioc("something", "unknown") is False
