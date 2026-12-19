
from datetime import datetime, timezone
from pathlib import Path

import pandas as pd

from app.feeds.otx_client import get_subscribed_pulses
from app.models.ioc import IOC, IOCType, Severity
from app.services.ioc_validator import validate_ioc
from app.analysis.risk_scoring import calculate_risk_score, get_severity


BASE_DIR = Path(__file__).resolve().parents[2]
OUTPUT_FILE = BASE_DIR / "data" / "otx_indicators.csv"

TYPE_MAPPING = {
    "ipv4": IOCType.IP,
    "domain": IOCType.DOMAIN,
    "hostname": IOCType.DOMAIN,
    "url": IOCType.URL,
    "filehash-md5": IOCType.HASH,
    "filehash-sha1": IOCType.HASH,
    "filehash-sha256": IOCType.HASH,
    "cve": IOCType.CVE,
}


def calculate_recency(created):
    if not created:
        return 50

    try:
        first_seen = datetime.fromisoformat(
            created.replace("Z", "+00:00")
        )

        if first_seen.tzinfo is None:
            first_seen = first_seen.replace(tzinfo=timezone.utc)

        age_days = max(
            0, (datetime.now(timezone.utc) - first_seen).days
        )

        return max(0, 100 - (age_days * 2))

    except (ValueError, TypeError):
        return 50


def ingest_otx():
    data = get_subscribed_pulses()
    records = {}

    skipped = 0

    for pulse in data.get("results", []):
        pulse_name = pulse.get("name", "Unknown pulse")
        pulse_tags = pulse.get("tags", [])

        for indicator in pulse.get("indicators", []):
            if not indicator.get("is_active", 1):
                skipped += 1
                continue

            value = str(indicator.get("indicator", "")).strip()
            otx_type = indicator.get("type", "").lower()

            ioc_type = TYPE_MAPPING.get(otx_type)

            if not ioc_type or not value:
                skipped += 1
                continue

            if not validate_ioc(value, otx_type):
                skipped += 1
                continue

            # Prototype defaults: OTX does not supply these
            # scoring inputs in every indicator response.
            confidence = 50
            source_reputation = 70
            internal_sightings = 0

            recency = calculate_recency(
                indicator.get("created")
            )

            risk_score = calculate_risk_score(
                source_reputation,
                confidence,
                recency,
                internal_sightings
            )

            created = indicator.get("created")

            try:
                first_seen = datetime.fromisoformat(
                    created.replace("Z", "+00:00")
                ) if created else datetime.now(timezone.utc)

                if first_seen.tzinfo is None:
                    first_seen = first_seen.replace(
                        tzinfo=timezone.utc
                    )
            except (ValueError, TypeError):
                first_seen = datetime.now(timezone.utc)

            description = (
                indicator.get("description")
                or indicator.get("title")
                or pulse_name
            )

            item = IOC(
                value=value,
                ioc_type=ioc_type,
                source="AlienVault OTX",
                confidence=confidence,
                risk_score=risk_score,
                severity=Severity(get_severity(risk_score)),
                first_seen=first_seen,
                tags=["OTX"] + [
                    str(tag) for tag in pulse_tags
                ],
                description=description
            )

            # Deduplicate using indicator type and value.
            key = (item.ioc_type.value, item.value.lower())
            records[key] = item.model_dump(mode="json")

    OUTPUT_FILE.parent.mkdir(parents=True, exist_ok=True)

    dataframe = pd.DataFrame(records.values())
    dataframe.to_csv(OUTPUT_FILE, index=False)

    print("OTX ingestion completed!")
    print(f"Unique valid indicators: {len(records)}")
    print(f"Skipped indicators: {skipped}")
    print(f"Output saved: {OUTPUT_FILE}")


if __name__ == "__main__":
    ingest_otx()
