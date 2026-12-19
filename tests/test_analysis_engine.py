from app.analysis.analysis_engine import analyze_iocs


def test_analysis_engine_returns_results():
    results = analyze_iocs("data/samples/sample_iocs.csv")

    assert not results.empty
    assert len(results) == 6


def test_analysis_engine_has_required_columns():
    results = analyze_iocs("data/samples/sample_iocs.csv")

    required_columns = [
        "IOC",
        "Type",
        "Source",
        "Confidence",
        "Risk Score",
        "Severity",
        "Validation"
    ]

    for column in required_columns:
        assert column in results.columns


def test_analysis_engine_scores_are_valid():
    results = analyze_iocs("data/samples/sample_iocs.csv")

    assert results["Risk Score"].between(0, 100).all()


def test_analysis_engine_severity_values():
    results = analyze_iocs("data/samples/sample_iocs.csv")

    allowed_levels = ["LOW", "MEDIUM", "HIGH", "CRITICAL"]

    assert results["Severity"].isin(allowed_levels).all()


def test_analysis_engine_marks_iocs_valid():
    results = analyze_iocs("data/samples/sample_iocs.csv")

    assert (results["Validation"] == "Valid").all()