from pathlib import Path
from app.analysis.analysis_engine import analyze_iocs

results = analyze_iocs()

output_path = Path("reports/ioc_analysis_report.csv")
output_path.parent.mkdir(parents=True, exist_ok=True)

results.to_csv(output_path, index=False)

print("IOC analysis report generated successfully!")
print("Saved at:", output_path.resolve())
print("Total records:", len(results))
