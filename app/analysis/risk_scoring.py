from datetime import datetime, timezone

def calculate_risk_score(
    source_reputation: int,
    confidence: int,
    recency: int,
    internal_sightings: int
) -> int:
    """
    Calculate IOC risk score from 0 to 100.

    Weights:
    Source reputation: 30%
    Confidence: 30%
    Recency: 20%
    Internal sightings: 20%
    """

    values = [
        source_reputation,
        confidence,
        recency,
        internal_sightings
    ]

    if any(not isinstance(value, int) or isinstance(value, bool) or not 0 <= value <= 100 for value in values):
        raise ValueError("All scoring inputs must be integers between 0 and 100.")

    score = (
        source_reputation * 0.30 +
        confidence * 0.30 +
        recency * 0.20 +
        internal_sightings * 0.20
    )

    return round(score)


def get_severity(score: int) -> str:
    if not isinstance(score, int) or isinstance(score, bool) or not 0 <= score <= 100:
        raise ValueError("Risk score must be an integer between 0 and 100.")

    if score >= 75:
        return "CRITICAL"
    elif score >= 50:
        return "HIGH"
    elif score >= 25:
        return "MEDIUM"
    return "LOW"
