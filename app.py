import streamlit as st
import pandas as pd
import re
from collections import Counter
from datetime import datetime

# ==========================================
# PAGE CONFIGURATION
# ==========================================

st.set_page_config(
    page_title="Cloud IDS/IPS",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)

# ==========================================
# PROFESSIONAL DARK DESIGN
# ==========================================

st.markdown("""
<style>

/* Main background */
.stApp {
    background: #071426;
    color: #FFFFFF !important;
}

/* Force white text everywhere */
.stApp,
.stApp p,
.stApp span,
.stApp label,
.stApp div,
.stApp li,
.stApp h1,
.stApp h2,
.stApp h3,
.stApp h4,
.stApp small,
.stApp strong {
    color: #FFFFFF !important;
}

/* Main headings */
h1, h2, h3 {
    font-weight: 700 !important;
}

/* Main content */
.block-container {
    padding-top: 2rem;
    padding-bottom: 3rem;
}

/* Sidebar */
[data-testid="stSidebar"] {
    background: #10243E !important;
    border-right: 1px solid #244568;
}

[data-testid="stSidebar"] * {
    color: #FFFFFF !important;
}

/* Header */
.main-header {
    background: linear-gradient(120deg, #102F50, #145B86);
    padding: 30px;
    border-radius: 18px;
    border: 1px solid #3175A5;
    margin-bottom: 25px;
    box-shadow: 0 5px 20px rgba(0,0,0,0.25);
}

.main-header h1 {
    color: #FFFFFF !important;
    font-size: 32px;
    margin-bottom: 8px;
}

.main-header p {
    color: #FFFFFF !important;
    font-size: 16px;
}

/* Metric cards */
[data-testid="stMetric"] {
    background: #142D49 !important;
    padding: 22px;
    border-radius: 15px;
    border: 1px solid #285277;
    box-shadow: 0 4px 12px rgba(0,0,0,0.2);
}

[data-testid="stMetricLabel"],
[data-testid="stMetricValue"],
[data-testid="stMetricDelta"] {
    color: #FFFFFF !important;
}

/* Buttons */
.stButton > button,
.stDownloadButton > button {
    background: #1769AA !important;
    color: #FFFFFF !important;
    border: 1px solid #398BC8 !important;
    border-radius: 9px !important;
    font-weight: bold;
    padding: 9px 18px;
}

.stButton > button:hover,
.stDownloadButton > button:hover {
    background: #2388CF !important;
    color: #FFFFFF !important;
}

/* File uploader */
[data-testid="stFileUploader"] {
    background: #142D49 !important;
    border: 1px dashed #4388B8 !important;
    border-radius: 14px;
    padding: 18px;
}

[data-testid="stFileUploader"] section {
    background: #142D49 !important;
}

[data-testid="stFileUploader"] button {
    background: #1769AA !important;
    color: #FFFFFF !important;
}

/* Input fields */
.stTextInput input,
.stTextArea textarea,
.stSelectbox div[data-baseweb="select"] {
    background: #142D49 !important;
    color: #FFFFFF !important;
}

/* Radio buttons */
.stRadio label {
    color: #FFFFFF !important;
}

/* Dataframe and tables */
[data-testid="stDataFrame"],
[data-testid="stTable"] {
    background: #142D49 !important;
    color: #FFFFFF !important;
}

/* Alerts */
[data-testid="stAlert"] {
    background: #142D49 !important;
    border-radius: 12px;
    border: 1px solid #3175A5;
}

[data-testid="stAlert"] * {
    color: #FFFFFF !important;
}

/* Expander */
[data-testid="stExpander"] {
    background: #142D49 !important;
    border: 1px solid #285277 !important;
    border-radius: 12px;
}

[data-testid="stExpander"] * {
    color: #FFFFFF !important;
}

/* Divider */
hr {
    border-color: #285277 !important;
}

/* Footer */
.footer {
    text-align: center;
    color: #FFFFFF !important;
    padding: 20px;
    margin-top: 35px;
    border-top: 1px solid #285277;
}

</style>
""", unsafe_allow_html=True)


# ==========================================
# SESSION STATE
# ==========================================

if "history" not in st.session_state:
    st.session_state.history = []


# ==========================================
# HEADER
# ==========================================

st.markdown("""
<div class="main-header">
    <h1>🛡️ CLOUD-BASED IDS/IPS</h1>
    <p>Intrusion Detection and Prevention System</p>
    <p>Advanced Security Log Analysis & Threat Detection</p>
</div>
""", unsafe_allow_html=True)


# ==========================================
# SIDEBAR
# ==========================================

st.sidebar.markdown("# 🛡️ SECURITY CENTER")
st.sidebar.markdown("---")

page = st.sidebar.radio(
    "MAIN MENU",
    [
        "Dashboard",
        "Attack History",
        "About System"
    ]
)

st.sidebar.markdown("---")
st.sidebar.markdown("### SYSTEM STATUS")
st.sidebar.success("Application Online")

st.sidebar.markdown("---")
st.sidebar.caption("Cloud IDS/IPS | Cyber Security Project")


# ==========================================
# LOG ANALYSIS
# ==========================================

def analyze_logs(content):

    lines = content.splitlines()

    failed_attempts = 0
    accepted_attempts = 0
    ip_counter = Counter()

    ip_pattern = r'\b(?:\d{1,3}\.){3}\d{1,3}\b'

    for line in lines:

        lower_line = line.lower()

        if (
            "failed password" in lower_line
            or "failure" in lower_line
            or "invalid password" in lower_line
        ):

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


# ==========================================
# DASHBOARD PAGE
# ==========================================

if page == "Dashboard":

    st.subheader("📊 Security Dashboard")

    st.write(
        "Upload your login log file to analyze activities "
        "and detect suspicious login attempts."
    )

    uploaded_file = st.file_uploader(
        "📂 Upload Security Log File",
        type=["txt", "log"],
        help="Supported formats: TXT and LOG"
    )

    if uploaded_file is not None:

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

        st.success("File analyzed successfully!")

        st.markdown("---")
        st.subheader("📈 ANALYSIS OVERVIEW")

        col1, col2, col3, col4 = st.columns(4)

        with col1:
            st.metric("LOG LINES", total_lines)

        with col2:
            st.metric("FAILED LOGINS", failed_attempts)

        with col3:
            st.metric("SUCCESSFUL LOGINS", accepted_attempts)

        with col4:
            st.metric("SUSPICIOUS IPs", len(suspicious_ips))

        st.markdown("---")

        # Threat detection

        st.subheader("🚨 THREAT DETECTION")

        if suspicious_ips:

            st.error("POSSIBLE BRUTE FORCE ATTACK DETECTED!")

            for ip, count in suspicious_ips.items():

                st.warning(
                    f"IP ADDRESS: {ip} | FAILED ATTEMPTS: {count}"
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

            st.success("No suspicious IP addresses detected.")

        # IP table

        st.markdown("---")
        st.subheader("🌐 IP ADDRESS ANALYSIS")

        if ip_counter:

            ip_df = pd.DataFrame(
                list(ip_counter.items()),
                columns=["IP Address", "Failed Attempts"]
            )

            ip_df = ip_df.sort_values(
                by="Failed Attempts",
                ascending=False
            )

            ip_df["Status"] = ip_df["Failed Attempts"].apply(
                lambda x: "Suspicious" if x >= 5 else "Normal"
            )

            st.dataframe(
                ip_df,
                use_container_width=True,
                hide_index=True
            )

            st.markdown("---")
            st.subheader("📊 FAILED LOGIN ATTEMPTS CHART")

            chart_df = ip_df.set_index("IP Address")[
                ["Failed Attempts"]
            ]

            st.bar_chart(chart_df)

        else:

            st.info("No IP addresses found in the uploaded file.")

        # Report

        st.markdown("---")
        st.subheader("📥 DOWNLOAD SECURITY REPORT")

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
            "⬇️ Download CSV Report",
            data=csv_data,
            file_name="security_report.csv",
            mime="text/csv"
        )


# ==========================================
# ATTACK HISTORY PAGE
# ==========================================

elif page == "Attack History":

    st.subheader("🚨 ATTACK HISTORY")

    st.write(
        "View suspicious activities detected during "
        "the current application session."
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
            "⬇️ Download Attack History",
            data=csv_history,
            file_name="attack_history.csv",
            mime="text/csv"
        )

        if st.button("Clear Attack History"):
            st.session_state.history = []
            st.rerun()

    else:

        st.info("No attacks recorded in this session.")


# ==========================================
# ABOUT SYSTEM PAGE
# ==========================================

elif page == "About System":

    st.subheader("ℹ️ ABOUT THE SYSTEM")

    st.markdown("""
    ### 🛡️ Cloud-Based Intrusion Detection and Prevention System

    This project is a cloud-hosted security prototype designed
    to analyze login log files and identify suspicious activities.

    ---

    ### MAIN FEATURES

    - Upload TXT and LOG files.
    - Analyze failed login attempts.
    - Identify suspicious IP addresses.
    - Detect possible Brute Force attacks.
    - Display security analysis and charts.
    - Generate downloadable security reports.

    ---

    ### DETECTION METHOD

    The system counts failed login attempts associated with
    each IP address.

    If an IP address has five or more failed login attempts,
    it is classified as suspicious.

    ---

    ### TECHNOLOGIES USED

    - Python
    - Streamlit
    - Pandas
    - Regular Expressions
    - Streamlit Community Cloud

    ---

    ### PROJECT PURPOSE

    To demonstrate how log analysis can help identify
    suspicious login behavior and support security monitoring.
    """)

# ==========================================
# FOOTER
# ==========================================

st.markdown("""
<div class="footer">
    🛡️ CLOUD-BASED IDS/IPS<br>
    Cyber Security Project
</div>
""", unsafe_allow_html=True)
