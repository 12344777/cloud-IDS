import streamlit as st
import pandas as pd
import re
from collections import Counter
from datetime import datetime

# ---------------- PAGE CONFIGURATION ----------------

st.set_page_config(
    page_title="Cloud-Based IDS/IPS",
    page_icon="🛡️",
    layout="wide"
)

# ---------------- CUSTOM DESIGN ----------------

st.markdown("""
<style>

/* Main background */
.stApp {
    background-color: #F3F6FB;
    color: #172B4D;
}

/* Main content */
.block-container {
    padding-top: 2rem;
    padding-bottom: 2rem;
}

/* All text */
html, body, [class*="css"] {
    color: #172B4D !important;
}

/* Headings */
h1, h2, h3, h4 {
    color: #123B65 !important;
    font-weight: 700 !important;
}

/* Paragraphs and labels */
p, label, span, li {
    color: #263B53 !important;
}

/* Sidebar */
[data-testid="stSidebar"] {
    background-color: #E4ECF5;
}

[data-testid="stSidebar"] * {
    color: #173653 !important;
}

/* Metric cards */
[data-testid="stMetric"] {
    background-color: #FFFFFF;
    border: 1px solid #D8E2EF;
    padding: 20px;
    border-radius: 12px;
    box-shadow: 0 2px 8px rgba(20, 50, 80, 0.06);
}

[data-testid="stMetricLabel"] {
    color: #52677D !important;
}

[data-testid="stMetricValue"] {
    color: #123B65 !important;
}

/* Buttons */
.stButton > button {
    background-color: #1769AA;
    color: white !important;
    border-radius: 8px;
    border: none;
    padding: 8px 18px;
    font-weight: 600;
}

.stButton > button:hover {
    background-color: #0E4F86;
    color: white !important;
}

/* Download button */
.stDownloadButton > button {
    background-color: #16805D;
    color: white !important;
    border-radius: 8px;
    border: none;
}

/* File uploader */
[data-testid="stFileUploader"] {
    background-color: #FFFFFF;
    border: 1px dashed #8BA9C7;
    border-radius: 12px;
    padding: 15px;
}

/* Tables */
[data-testid="stDataFrame"] {
    background-color: white;
}

/* Alerts */
[data-testid="stAlert"] {
    border-radius: 10px;
}

/* Divider */
hr {
    border-color: #D5E0EC;
}

</style>
""", unsafe_allow_html=True)


# ---------------- SESSION STATE ----------------

if "history" not in st.session_state:
    st.session_state.history = []


# ---------------- HEADER ----------------

st.markdown("""
<div style="
    background: linear-gradient(120deg, #123B65, #2476B8);
    padding: 28px;
    border-radius: 15px;
    margin-bottom: 25px;
">
    <h1 style="color:white !important; margin:0;">
        🛡️ Cloud-Based IDS/IPS
    </h1>
    <p style="color:#EAF4FF !important; font-size:17px; margin-top:10px;">
        Intrusion Detection and Prevention System
    </p>
    <p style="color:#DCEBFA !important; margin-bottom:0;">
        Security Log Analysis and Suspicious Activity Detection
    </p>
</div>
""", unsafe_allow_html=True)


# ---------------- SIDEBAR ----------------

st.sidebar.title("🛡️ Security System")

page = st.sidebar.radio(
    "Navigation",
    ["Dashboard", "Attack History", "About System"]
)

st.sidebar.markdown("---")
st.sidebar.info(
    "This application analyzes uploaded login log files "
    "to detect suspicious login activities."
)


# ---------------- LOG ANALYSIS FUNCTION ----------------

def analyze_logs(file_content):

    lines = file_content.splitlines()

    failed_attempts = 0
    accepted_attempts = 0
    ip_counter = Counter()

    ip_pattern = r'\b(?:\d{1,3}\.){3}\d{1,3}\b'

    for line in lines:

        lower_line = line.lower()

        if any(word in lower_line for word in [
            "failed password",
            "failure",
            "invalid password"
        ]):

            failed_attempts += 1

            ip_match = re.search(ip_pattern, line)

            if ip_match:
                ip_counter[ip_match.group()] += 1

        elif "accepted password" in lower_line:
            accepted_attempts += 1

    suspicious_ips = {
        ip: count
        for ip, count in ip_counter.items()
        if count >= 5
    }

    return (
        len(lines),
        failed_attempts,
        accepted_attempts,
        ip_counter,
        suspicious_ips
    )


# ---------------- DASHBOARD ----------------

if page == "Dashboard":

    st.subheader("📊 Security Dashboard")

    st.write(
        "Upload a login log file to analyze login activities "
        "and detect possible brute force attacks."
    )

    uploaded_file = st.file_uploader(
        "Upload Log File",
        type=["txt", "log"],
        help="Upload a TXT or LOG file containing login records."
    )

    if uploaded_file is not None:

        try:
            content = uploaded_file.getvalue().decode(
                "utf-8",
                errors="replace"
            )

            (
                total_lines,
                failed_attempts,
                accepted_attempts,
                ip_counter,
                suspicious_ips
            ) = analyze_logs(content)

            st.success("File uploaded and analyzed successfully!")

            st.markdown("---")
            st.subheader("📈 Analysis Results")

            col1, col2, col3, col4 = st.columns(4)

            with col1:
                st.metric(
                    "Log Lines Analyzed",
                    total_lines
                )

            with col2:
                st.metric(
                    "Failed Login Attempts",
                    failed_attempts
                )

            with col3:
                st.metric(
                    "Successful Logins",
                    accepted_attempts
                )

            with col4:
                st.metric(
                    "Suspicious IPs",
                    len(suspicious_ips)
                )

            st.markdown("---")

            # Suspicious activity alert

            if suspicious_ips:

                st.error(
                    "⚠️ Possible Brute Force Attack Detected!"
                )

                for ip, count in suspicious_ips.items():

                    st.warning(
                        f"Suspicious IP: {ip} | "
                        f"Failed Attempts: {count}"
                    )

                    record = {
                        "IP Address": ip,
                        "Failed Attempts": count,
                        "Attack Type": "Possible Brute Force",
                        "Detection Time": datetime.now().strftime(
                            "%Y-%m-%d %H:%M:%S"
                        )
                    }

                    if record not in st.session_state.history:
                        st.session_state.history.append(record)

            else:

                st.success(
                    "No suspicious IP addresses detected."
                )

            # IP analysis table

            st.markdown("---")
            st.subheader("🌐 IP Address Analysis")

            if ip_counter:

                ip_df = pd.DataFrame(
                    list(ip_counter.items()),
                    columns=["IP Address", "Failed Attempts"]
                )

                ip_df = ip_df.sort_values(
                    by="Failed Attempts",
                    ascending=False
                )

                ip_df["Status"] = ip_df[
                    "Failed Attempts"
                ].apply(
                    lambda x: "Suspicious" if x >= 5 else "Normal"
                )

                st.dataframe(
                    ip_df,
                    use_container_width=True,
                    hide_index=True
                )

                st.subheader("📊 Failed Attempts Chart")

                chart_df = ip_df.set_index("IP Address")[
                    ["Failed Attempts"]
                ]

                st.bar_chart(chart_df)

            else:

                st.info(
                    "No IP addresses were found in the uploaded file."
                )

            # Download report

            st.markdown("---")
            st.subheader("📥 Download Security Report")

            report_df = pd.DataFrame(
                list(ip_counter.items()),
                columns=["IP Address", "Failed Attempts"]
            )

            if not report_df.empty:

                report_df["Status"] = report_df[
                    "Failed Attempts"
                ].apply(
                    lambda x: "Suspicious" if x >= 5 else "Normal"
                )

            csv_data = report_df.to_csv(
                index=False
            ).encode("utf-8-sig")

            st.download_button(
                label="Download CSV Report",
                data=csv_data,
                file_name="security_report.csv",
                mime="text/csv"
            )

        except Exception as error:

            st.error(f"Error analyzing file: {error}")


# ---------------- ATTACK HISTORY ----------------

elif page == "Attack History":

    st.subheader("🚨 Attack History")

    st.write(
        "This page displays suspicious activities detected "
        "during the current application session."
    )

    if st.session_state.history:

        history_df = pd.DataFrame(
            st.session_state.history
        )

        st.dataframe(
            history_df,
            use_container_width=True,
            hide_index=True
        )

        csv_history = history_df.to_csv(
            index=False
        ).encode("utf-8-sig")

        st.download_button(
            "Download Attack History",
            data=csv_history,
            file_name="attack_history.csv",
            mime="text/csv"
        )

        if st.button("Clear Attack History"):
            st.session_state.history = []
            st.rerun()

    else:

        st.info(
            "No attacks have been recorded in this session yet."
        )


# ---------------- ABOUT SYSTEM ----------------

elif page == "About System":

    st.subheader("ℹ️ About the System")

    st.markdown("""
    ### Cloud-Based Intrusion Detection and Prevention System

    This project is a security application designed to analyze
    login log files and identify suspicious login activities.

    **Main Features:**

    - Upload and analyze TXT and LOG files.
    - Detect failed login attempts.
    - Identify suspicious IP addresses.
    - Detect possible Brute Force attacks.
    - Display security analysis results.
    - Generate downloadable CSV reports.

    **Detection Method:**

    The system counts failed login attempts from each IP address.
    If an IP address has five or more failed attempts, it is
    classified as suspicious.

    **Technologies Used:**

    - Python
    - Streamlit
    - Pandas
    - Regular Expressions
    - Streamlit Community Cloud

    **Important Note:**

    This prototype analyzes uploaded log files. It does not
    continuously monitor network traffic or automatically block
    suspicious IP addresses.
    """)

    st.markdown("---")

    st.caption(
        "Cloud-Based IDS/IPS | Cyber Security Project"
    )
