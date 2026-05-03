import sys
from pathlib import Path

import pandas as pd
import streamlit as st

from src.ai_explainer import generate_ai_explanation


# This finds the main project folder.
# Example: c:/ai-cloud-threat-dashboard
PROJECT_ROOT = Path(__file__).resolve().parents[1]

# This lets Python import files from the src/ folder.
sys.path.append(str(PROJECT_ROOT))


from src.parser import parse_cloudtrail_logs
from src.detection_rules import run_detection_rules


st.set_page_config(
    page_title="AI-Augmented Cloud Threat Detection Dashboard",
    page_icon="🛡️",
    layout="wide",
)


st.title("AI-Augmented Cloud Threat Detection Dashboard")

st.write(
    "This dashboard analyzes AWS CloudTrail-style logs, detects suspicious cloud activity, "
    "and displays security alerts with severity and risk scores."
)


DATA_PATH = PROJECT_ROOT / "data" / "sample.clodtrail.json"


events = parse_cloudtrail_logs(str(DATA_PATH))
alerts = run_detection_rules(events)


if not alerts:
    st.success("No suspicious activity detected.")
else:
    df = pd.DataFrame(alerts)

    selected_severities = st.sidebar.multiselect(
    "Filter by severity",
    options=df["severity"].unique(),
    default=df["severity"].unique()
)
    
    filtered_df = df[df["severity"].isin(selected_severities)]

    if filtered_df.empty:
        st.warning("No alerts match the selected filters.")
        st.stop()

    total_alerts = len(filtered_df)
    critical_alerts = len(filtered_df[filtered_df["severity"] == "Critical"])
    high_alerts = len(filtered_df[filtered_df["severity"] == "High"])
    medium_alerts = len(filtered_df[filtered_df["severity"] == "Medium"])
    low_alerts = len(filtered_df[filtered_df["severity"] == "Low"])

    col1, col2, col3, col4, col5 = st.columns(5)

    col1.metric("Total Alerts", total_alerts)
    col2.metric("Critical", critical_alerts)
    col3.metric("High", high_alerts)
    col4.metric("Medium", medium_alerts)
    col5.metric("Low", low_alerts)

    st.subheader("Alerts by Severity")
    severity_counts = filtered_df["severity"].value_counts()
    st.bar_chart(severity_counts)


    st.subheader("Top Source IPs")
    ip_counts = filtered_df["source_ip"].value_counts()
    st.bar_chart(ip_counts)

    

    st.subheader("Detected Security Alerts")

    display_columns = [
    "event_time",
    "alert_type",
    "severity",
    "risk_score",
    "username",
    "user_type",
    "source_ip",
    "aws_region",
    "event_name",
]

    st.subheader("AI Alert Explanation")

    filtered_df = filtered_df.reset_index(drop=True)

    alert_options = [
        f"{row['alert_type']} | {row['username']} | {row['source_ip']} | {row['event_time']}"
        for _, row in filtered_df.iterrows()
    ]

    selected_option = st.selectbox(
        "Select an alert to explain",
        alert_options
    )

    selected_index = alert_options.index(selected_option)
    selected_alert = filtered_df.iloc[selected_index].to_dict()

    if st.button("Generate AI Explanation"):
        with st.spinner("Generating explanation..."):
            explanation = generate_ai_explanation(selected_alert)

        st.write(explanation)

    

    st.dataframe(filtered_df[display_columns], width="stretch")