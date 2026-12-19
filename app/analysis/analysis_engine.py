import pandas as pd

from app.analysis.risk_scoring import calculate_risk_score, get_severity
from app.services.ioc_validator import validate_ioc


def analyze_iocs(file_path="data/samples/sample_iocs.csv"):
    df = pd.read_csv(file_path)

    results = []

    for _, row in df.iterrows():
        value = str(row["value"]).strip()
        ioc_type = str(row["ioc_type"]).strip().lower()

        is_valid = validate_ioc(value, ioc_type)

        if not is_valid:
            continue

        score = calculate_risk_score(
            int(row["source_reputation"]),
            int(row["confidence"]),
            int(row["recency"]),
            int(row["internal_sightings"])
        )

        results.append({
            "IOC": value,
            "Type": ioc_type.upper(),
            "Source": row["source"],
            "Confidence": int(row["confidence"]),
            "Risk Score": score,
            "Severity": get_severity(score),
            "Validation": "Valid"
        })

    return pd.DataFrame(results)


if __name__ == "__main__":
    results = analyze_iocs()
    print("\nSENTINOVA THREATLENS - IOC ANALYSIS")
    print("=" * 65)
    print(results.to_string(index=False))
    print("\nTotal valid IOCs:", len(results))
