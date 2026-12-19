
import pytest

from app.analysis.risk_scoring import (
    calculate_risk_score,
    get_severity
)


def test_risk_score_calculation():
    score = calculate_risk_score(90, 85, 80, 75)
    assert score == 84


@pytest.mark.parametrize("score,expected", [
    (0, "LOW"),
    (24, "LOW"),
    (25, "MEDIUM"),
    (49, "MEDIUM"),
    (50, "HIGH"),
    (74, "HIGH"),
    (75, "CRITICAL"),
    (100, "CRITICAL"),
])
def test_severity_levels(score, expected):
    assert get_severity(score) == expected


def test_invalid_risk_input():
    with pytest.raises(ValueError):
        calculate_risk_score(110, 50, 50, 50)


def test_invalid_severity_score():
    with pytest.raises(ValueError):
        get_severity(150)
