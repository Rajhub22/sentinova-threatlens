
import ipaddress
import re
from urllib.parse import urlparse


def validate_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def validate_domain(value: str) -> bool:
    if len(value) > 253:
        return False

    pattern = r"^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$"
    return bool(re.fullmatch(pattern, value))


def validate_url(value: str) -> bool:
    try:
        parsed = urlparse(value)
        return (
            parsed.scheme in ("http", "https")
            and bool(parsed.hostname)
        )
    except ValueError:
        return False


def validate_hash(value: str) -> bool:
    return bool(
        re.fullmatch(
            r"(?:[a-fA-F0-9]{32}|[a-fA-F0-9]{40}|[a-fA-F0-9]{64})",
            value
        )
    )


def validate_cve(value: str) -> bool:
    return bool(
        re.fullmatch(r"CVE-\d{4}-\d{4,}", value, re.IGNORECASE)
    )


def validate_ioc(value: str, ioc_type: str) -> bool:
    value = value.strip()
    ioc_type = ioc_type.strip().lower()

    validators = {
        "ip": validate_ip,
        "ipv4": validate_ip,
        "domain": validate_domain,
        "hostname": validate_domain,
        "url": validate_url,
        "hash": validate_hash,
        "filehash-md5": validate_hash,
        "filehash-sha1": validate_hash,
        "filehash-sha256": validate_hash,
        "cve": validate_cve,
    }

    validator = validators.get(ioc_type)

    if validator is None:
        return False

    return validator(value)
