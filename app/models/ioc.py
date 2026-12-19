from datetime import datetime, timezone
from enum import Enum
from pydantic import BaseModel, Field, field_validator
from typing import Optional


class IOCType(str, Enum):
    IP = "ip"
    DOMAIN = "domain"
    URL = "url"
    HASH = "hash"
    CVE = "cve"


class Severity(str, Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class IOC(BaseModel):
    value: str = Field(..., min_length=1)
    ioc_type: IOCType
    source: str = "Manual"
    confidence: int = Field(default=50, ge=0, le=100)
    risk_score: int = Field(default=0, ge=0, le=100)
    severity: Severity = Severity.LOW
    first_seen: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc)
    )
    tags: list[str] = Field(default_factory=list)
    description: Optional[str] = None

    @field_validator("value")
    @classmethod
    def clean_value(cls, value):
        return value.strip()
