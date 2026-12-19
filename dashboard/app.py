
import sys
from pathlib import Path

import pandas as pd
import plotly.express as px
import streamlit as st

ROOT_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT_DIR))

from app.analysis.analysis_engine import analyze_iocs

st.set_page_config(
    page_title="Sentinova ThreatLens",
    page_icon="🛡️",
    layout="wide"
)

st.title("🛡️ SENTINOVA THREATLENS")
st.subheader("Cyber Threat Intelligence Dashboard")

st.info(
    "Dashboard combines synthetic training data with indicators "
    "retrieved from AlienVault OTX. OTX risk scores are prototype "
    "estimates, not independently verified threat verdicts."
)

try:
    # Load synthetic training indicators
    sample_data = analyze_iocs(
        ROOT_DIR / "data" / "samples" / "sample_iocs.csv"
    )

    sample_data["Data Source"] = "Synthetic Training"
    sample_data["First Seen"] = ""
    sample_data["Tags"] = ""
    sample_data["Description"] = ""

    # Load OTX indicators
    otx_file = ROOT_DIR / "data" / "otx_indicators.csv"

    if otx_file.exists():
        otx_raw = pd.read_csv(otx_file)

        otx_data = pd.DataFrame({
            "IOC": otx_raw["value"],
            "Type": otx_raw["ioc_type"].str.upper(),
            "Source": otx_raw["source"],
            "Confidence": otx_raw["confidence"],
            "Risk Score": otx_raw["risk_score"],
            "Severity": otx_raw["severity"].str.upper(),
            "Validation": "Valid",
            "Data Source": "AlienVault OTX",
            "First Seen": otx_raw["first_seen"],
            "Tags": otx_raw["tags"],
            "Description": otx_raw["description"]
        })
    else:
        otx_data = pd.DataFrame()

    # Combine both sources
    data = pd.concat(
        [sample_data, otx_data],
        ignore_index=True
    )

    if data.empty:
        st.warning("No indicators available.")
        st.stop()

    # Sidebar filters
    st.sidebar.header("Dashboard Filters")

    severity_options = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]

    selected_severity = st.sidebar.multiselect(
        "Filter by severity",
        severity_options,
        default=severity_options
    )

    ioc_types = sorted(data["Type"].dropna().unique().tolist())

    selected_types = st.sidebar.multiselect(
        "Filter by IOC type",
        ioc_types,
        default=ioc_types
    )

    source_options = sorted(
        data["Data Source"].dropna().unique().tolist()
    )

    selected_sources = st.sidebar.multiselect(
        "Filter by data source",
        source_options,
        default=source_options
    )

    filtered = data[
        data["Severity"].isin(selected_severity)
        & data["Type"].isin(selected_types)
        & data["Data Source"].isin(selected_sources)
    ]

    # Security overview
    st.markdown("### Security Overview")

    col1, col2, col3, col4 = st.columns(4)

    col1.metric("Total IOCs", len(data))
    col2.metric(
        "Critical",
        int((data["Severity"] == "CRITICAL").sum())
    )
    col3.metric(
        "High",
        int((data["Severity"] == "HIGH").sum())
    )
    col4.metric(
        "Medium",
        int((data["Severity"] == "MEDIUM").sum())
    )

    st.caption(
        f"Synthetic training: {len(sample_data)} | "
        f"AlienVault OTX: {len(otx_data)}"
    )

    st.divider()

    # Charts
    chart_col1, chart_col2 = st.columns(2)

    with chart_col1:
        st.markdown("### Severity Distribution")

        severity_counts = (
            data["Severity"]
            .value_counts()
            .reindex(severity_options, fill_value=0)
            .reset_index()
        )

        severity_counts.columns = ["Severity", "Count"]

        fig = px.pie(
            severity_counts,
            names="Severity",
            values="Count",
            hole=0.45,
            title="IOC Severity Breakdown"
        )

        st.plotly_chart(fig, use_container_width=True)

    with chart_col2:
        st.markdown("### Risk Score Analysis")

        fig = px.histogram(
            data,
            x="Risk Score",
            color="Severity",
            nbins=10,
            title="Risk Score Distribution"
        )

        st.plotly_chart(fig, use_container_width=True)

    st.divider()

    # IOC records
    st.markdown("### IOC Intelligence Records")

    search = st.text_input("Search IOC, type or source")

    if search:
        filtered = filtered[
            filtered.astype(str).apply(
                lambda column: column.str.contains(
                    search,
                    case=False,
                    na=False
                )
            ).any(axis=1)
        ]

    st.dataframe(
        filtered,
        use_container_width=True,
        hide_index=True
    )

    csv_data = filtered.to_csv(index=False).encode("utf-8")

    st.download_button(
        label="Download IOC Report (CSV)",
        data=csv_data,
        file_name="sentinova_ioc_report.csv",
        mime="text/csv"
    )

    st.caption(
        f"Showing {len(filtered)} of {len(data)} indicators."
    )

except Exception as error:
    st.error(f"Dashboard could not load: {error}")
