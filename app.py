import streamlit as st
import pandas as pd
import re
from collections import Counter
from datetime import datetime

# =====================================
# PAGE CONFIGURATION
# =====================================

st.set_page_config(
    page_title="Cloud-Based IDS/IPS",
    page_icon="🛡️",
    layout="wide"
)

# =====================================
# DARK THEME
# =====================================

st.markdown("""
<style>
.stApp {
    background-color: #081525;
    color: #FFFFFF !important;
}

.stApp p,
.stApp span,
.stApp label,
.stApp h1,
.stApp h2,
.stApp h3,
.stApp h4,
.stApp li {
    color: #FFFFFF !important;
}

.block-container {
    padding-top: 2rem;
    padding-bottom: 3rem;
}

[data-testid="stSidebar"] {
    background-color: #10243B;
    border-right: 1px solid #294764;
}

[data-testid="stSidebar"] * {
    color: #FFFFFF !important;
}

.header-box {
    background: linear-gradient(120deg, #123456, #176B9B);
    border: 1px solid #317BA9;
    border-radius: 18px;
    padding: 28px;
    margin-bottom: 25px;
}

.header-box h1 {
    color: #FFFFFF !important;
    font-size: 30px;
}

.header-box p {
    color: #FFFFFF !important;
    font-size: 15px;
}

[data-testid="stMetric"] {
    background: #142B45;
    border: 1px solid #315574;
    border-radius: 14px;
    padding: 18px;
}

[data-testid="stMetricLabel"],
[data-testid="stMetricValue"] {
    color: #FFFFFF !important;
}

.stButton > button,
.stDownloadButton > button {
    background-color: #1769AA !important;
    color: #FFFFFF !important;
    border: 1px solid #398BC8 !important;
    border-radius: 9px !important;
    font-weight: bold;
}

[data-testid="stFileUploader"] {
    background: #142B45;
    border: 1px dashed #4A91C0;
    border-radius: 14px;
    padding: 15px;
}

[data-testid="stFileUploader"] * {
    color: #FFFFFF !important;
}

[data-testid="stAlert"] {
    border-radius: 12px;
}

[data-testid="stAlert"] * {
    color: #FFFFFF !important;
}

hr {
    border-color: #294764 !important;
}

.footer {
    text-align: center;
    color: #FFFFFF !important;
    border-top: 1px solid #294764;
    padding: 20px;
    margin-top: 35px;
}
</style>
""", unsafe_allow_html=True)


# =====================================
# SESSION STATE
# =====================================

if "history" not in st.session_state:
    st.session_state.history = []


# =====================================
# HEADER
# =====================================

st.markdown("""
<div class="header-box">
    <h1>🛡️ CLOUD-BASED IDS/IPS</h1>
    <p>Intrusion Detection and Prevention System</p>
    <p>Security Log Analysis | Suspicious Activity Detection</p>
</div>
""", unsafe_allow_html=True)


# =====================================
# SIDEBAR
# =====================================

st.sidebar.markdown("# 🛡️ SECURITY CENTER")
st.sidebar.markdown("---")

page = st.sidebar.radio(
    "MAIN MENU",
    ["Dashboard", "Attack History", "About System"]
)

st.sidebar.markdown("---")
st.sidebar.markdown("### SYSTEM STATUS")
st.sidebar.success("Application Online")
st.sidebar.markdown("---")
st.sidebar.caption("Cyber Security Project")


# =====================================
# LOG ANALYSIS FUNCTION
# =====================================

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


# =====================================
# CHART FUNCTION
# =====================================

def display_ip_chart(ip_counter):

    st.subheader("📊 FAILED LOGIN ATTEMPTS CHART")

    if not ip_counter:
        st.info("No failed login attempts with IP addresses found.")
        return

    sorted_ips = sorted(
        ip_counter.items(),
        key=lambda item: item[1],
        reverse=True
    )

    for ip, count in sorted_ips:

        st.markdown(f"**IP Address: {ip}**")

        st.progress(
            count / max(ip_counter.values()),
            text=f"{count} failed login attempts"
        )

        if count >= 5:
            st.error("Suspicious IP")
        else:
            st.success("Normal IP")

        st.markdown("---")


# =====================================
# DASHBOARD
# =====================================

if page == "Dashboard":

    st.subheader("📊 SECURITY DASHBOARD")

    st.write(
        "Upload a login log file to analyze login activities "
        "and identify suspicious IP addresses."
    )

    uploaded_file = st.file_uploader(
        "📂 Upload Security Log File",
        type=["txt", "log"]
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

        st.success("File uploaded and analyzed successfully.")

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

        # THREAT DETECTION

        st.markdown("---")
        st.subheader("🚨 THREAT DETECTION")

        if suspicious_ips:

            st.error("POSSIBLE BRUTE FORCE ATTACK DETECTED!")

            for ip, count in suspicious_ips.items():

                st.warning(
                    f"IP ADDRESS: {ip} | FAILED ATTEMPTS: {count}"
                )

                existing = any(
                    item["IP Address"] == ip
                    and item["Failed Attempts"] == count
                    for item in st.session_state.history
                )

                if not existing:

                    st.session_state.history.append({
                        "IP Address": ip,
                        "Failed Attempts": count,
                        "Attack Type": "Possible Brute Force",
                        "Detection Time": datetime.now().strftime(
                            "%Y-%m-%d %H:%M:%S"
                        )
                    })

        else:

            st.success("No suspicious IP addresses detected.")

        # IP ANALYSIS TABLE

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

        else:

            st.info("No IP addresses found in the uploaded file.")

        # CHART

        st.markdown("---")
        display_ip_chart(ip_counter)

        # DOWNLOAD REPORT

        st.markdown("---")
        st.subheader("📥 SECURITY REPORT")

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
            label="⬇️ Download CSV Report",
            data=csv_data,
            file_name="security_report.csv",
            mime="text/csv"
        )


# =====================================
# ATTACK HISTORY
# =====================================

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


# =====================================
# ABOUT SYSTEM
# =====================================

elif page == "About System":

    st.subheader("ℹ️ ABOUT THE SYSTEM")

    st.markdown("""
    ### 🛡️ Cloud-Based Intrusion Detection and Prevention System

    This project is a cloud-hosted security prototype that
    analyzes uploaded login log files to identify suspicious
    login activities.

    ---

    ### MAIN FEATURES

    - Upload TXT and LOG files.
    - Analyze failed login attempts.
    - Identify suspicious IP addresses.
    - Detect possible Brute Force attacks.
    - Display security analysis and charts.
    - Generate downloadable CSV reports.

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


# =====================================
# FOOTER
# =====================================

st.markdown("""
<div class="footer">
    🛡️ CLOUD-BASED IDS/IPS<br>
    Cyber Security Project
</div>
""", unsafe_allow_html=True)
