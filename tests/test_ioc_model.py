import pytest
from app.models.ioc import IOC, IOCType, Severity


def test_create_ip_ioc():
    ioc = IOC(
        value="192.0.2.10",
        ioc_type=IOCType.IP,
        source="AlienVault OTX",
        confidence=90,
        risk_score=80,
        severity=Severity.CRITICAL
    )

    assert ioc.value == "192.0.2.10"
    assert ioc.ioc_type == IOCType.IP
    assert ioc.risk_score == 80


def test_create_cve_ioc():
    ioc = IOC(
        value="CVE-2024-12345",
        ioc_type=IOCType.CVE,
        source="Manual",
        confidence=85,
        risk_score=75,
        severity=Severity.CRITICAL
    )

    assert ioc.ioc_type == IOCType.CVE
    assert ioc.value == "CVE-2024-12345"


def test_ioc_value_is_trimmed():
    ioc = IOC(
        value="  example.com  ",
        ioc_type=IOCType.DOMAIN,
        source="Manual",
        confidence=50,
        risk_score=30,
        severity=Severity.MEDIUM
    )

    assert ioc.value == "example.com"


def test_invalid_confidence():
    with pytest.raises(ValueError):
        IOC(
            value="192.0.2.10",
            ioc_type=IOCType.IP,
            source="Manual",
            confidence=150,
            risk_score=50,
            severity=Severity.HIGH
        )


def test_invalid_risk_score():
    with pytest.raises(ValueError):
        IOC(
            value="example.com",
            ioc_type=IOCType.DOMAIN,
            source="Manual",
            confidence=50,
            risk_score=150,
            severity=Severity.HIGH
        )