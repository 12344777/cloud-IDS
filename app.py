import streamlit as st
import re
import pandas as pd
from collections import Counter
from datetime import datetime

st.set_page_config(
    page_title="Cloud IDS Security System",
    page_icon="🛡️",
    layout="wide"
)

st.markdown("""
<style>
.stApp {
    background-color: #f4f7fb;
    color: #1e293b;
}
h1, h2, h3, p, label, span {
    color: #1e293b;
}
div[data-testid="stMetric"] {
    background-color: white;
    padding: 20px;
    border-radius: 12px;
    border: 1px solid #dbe3ef;
}
.stButton button {
    background-color: #2563eb;
    color: white !important;
    border-radius: 8px;
}
.stButton button p {
    color: white !important;
}
section[data-testid="stSidebar"] {
    background-color: #e8eef7;
}
</style>
""", unsafe_allow_html=True)

if "history" not in st.session_state:
    st.session_state.history = []

if "results" not in st.session_state:
    st.session_state.results = None

st.title("🛡️ Cloud-Based Intrusion Detection System")
st.subheader("Security Monitoring Dashboard")
st.success("IDS Dashboard is Running")

st.sidebar.title("🛡️ Navigation")

page = st.sidebar.radio(
    "Select Page",
    ["Dashboard", "Attack History", "About System"]
)

if page == "Dashboard":

    st.header("Security Overview")

    uploaded_file = st.file_uploader(
        "Upload Login Log File",
        type=["txt", "log"]
    )

    if uploaded_file is not None:

        if st.button("Analyze Security Logs"):

            content = uploaded_file.getvalue().decode(
                "utf-8", errors="ignore"
            )

            lines = content.splitlines()
            failed_ips = []

            for line in lines:
                failed = re.search(
                    r"failed|failure|invalid password",
                    line,
                    re.I
                )

                if failed:
                    match = re.search(
                        r"\b(?:\d{1,3}\.){3}\d{1,3}\b",
                        line
                    )

                    if match:
                        failed_ips.append(match.group())

            ip_counts = Counter(failed_ips)

            suspicious = {
                ip: count
                for ip, count in ip_counts.items()
                if count >= 5
            }

            st.session_state.results = {
                "failed": len(failed_ips),
                "suspicious": suspicious,
                "counts": dict(ip_counts),
                "lines": len(lines)
            }

            for ip, count in suspicious.items():
                record = {
                    "Time": datetime.now().strftime(
                        "%Y-%m-%d %H:%M:%S"
                    ),
                    "IP Address": ip,
                    "Failed Attempts": count,
                    "Attack Type": "Possible Brute Force"
                }

                if record not in st.session_state.history:
                    st.session_state.history.append(record)

    if st.session_state.results is not None:

        result = st.session_state.results

        st.header("Analysis Results")

        col1, col2, col3 = st.columns(3)

        col1.metric("Failed Login Attempts", result["failed"])
        col2.metric("Suspicious IPs", len(result["suspicious"]))
        col3.metric("Log Lines Analyzed", result["lines"])

        if result["suspicious"]:
            st.error("Suspicious Activity Detected!")

            for ip, count in result["suspicious"].items():
                st.warning(
                    f"Possible Brute Force Attack | "
                    f"IP: {ip} | Attempts: {count}"
                )
        else:
            st.success("No Brute Force Attack Detected")

        st.header("Login Attempts by IP")

        if result["counts"]:
            chart = pd.DataFrame(
                list(result["counts"].items()),
                columns=["IP Address", "Attempts"]
            )
            st.bar_chart(chart.set_index("IP Address"))

        st.header("Suspicious IP Addresses")

        if result["suspicious"]:
            data = pd.DataFrame([
                {
                    "IP Address": ip,
                    "Failed Attempts": count,
                    "Threat": "High"
                }
                for ip, count in result["suspicious"].items()
            ])

            st.dataframe(data, use_container_width=True)
        else:
            st.info("No suspicious IP addresses found.")

        report = pd.DataFrame([
            {
                "IP Address": ip,
                "Failed Attempts": count,
                "Attack Type": "Possible Brute Force"
            }
            for ip, count in result["suspicious"].items()
        ])

        st.download_button(
            "Download Security Report",
            data=report.to_csv(index=False),
            file_name="IDS_Security_Report.csv",
            mime="text/csv"
        )

elif page == "Attack History":

    st.header("🚨 Attack History")

    if st.session_state.history:
        history_df = pd.DataFrame(st.session_state.history)

        st.dataframe(
            history_df,
            use_container_width=True
        )

        st.download_button(
            "Download Attack History",
            data=history_df.to_csv(index=False),
            file_name="Attack_History.csv",
            mime="text/csv"
        )
    else:
        st.info("No attacks recorded yet. Upload a log file first.")

elif page == "About System":

    st.header("About Cloud IDS")

    st.write("""
    This project is a Cloud-Based Intrusion Detection
    System prototype designed to analyze login logs
    and identify suspicious activities.
    """)

    st.subheader("Main Features")

    st.write("""
    - Login log file analysis
    - Failed login detection
    - Suspicious IP identification
    - Brute Force attack detection
    - Attack history
    - Security reports
    - Data visualization
    """)

    st.subheader("Technologies Used")

    st.write("""
    - Python
    - Streamlit
    - Pandas
    - Regular Expressions
    """)

st.divider()

st.caption(
    "Cloud-Based IDS | Cyber Security Project | Security Monitoring Prototype"
)
