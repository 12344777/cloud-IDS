import streamlit as st
import pandas as pd
import re
import sqlite3
import ipaddress
from datetime import datetime
from collections import defaultdict

# ==========================================
# PAGE CONFIGURATION
# ==========================================

st.set_page_config(
    page_title="Cloud Security Center",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)

# ==========================================
# DATABASE
# ==========================================

DB_NAME = "security_logs.db"

def get_connection():
    return sqlite3.connect(DB_NAME)

def initialize_database():
    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS analyses (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            filename TEXT,
            analysis_time TEXT,
            total_lines INTEGER,
            failed_attempts INTEGER,
            successful_logins INTEGER,
            suspicious_ips INTEGER
        )
    """)

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS detections (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            analysis_id INTEGER,
            ip_address TEXT,
            failed_attempts INTEGER,
            successful_logins INTEGER,
            unique_users INTEGER,
            attack_type TEXT,
            severity TEXT,
            reason TEXT,
            FOREIGN KEY (analysis_id) REFERENCES analyses(id)
        )
    """)

    conn.commit()
    conn.close()


def save_analysis(filename, total_lines, failed, successful, detections):
    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute("""
        INSERT INTO analyses
        (filename, analysis_time, total_lines,
         failed_attempts, successful_logins, suspicious_ips)
        VALUES (?, ?, ?, ?, ?, ?)
    """, (
        filename,
        datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        total_lines,
        failed,
        successful,
        len(detections)
    ))

    analysis_id = cursor.lastrowid

    for item in detections:
        cursor.execute("""
            INSERT INTO detections
            (analysis_id, ip_address, failed_attempts,
             successful_logins, unique_users,
             attack_type, severity, reason)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            analysis_id,
            item["IP Address"],
            item["Failed Attempts"],
            item["Successful Logins"],
            item["Unique Users"],
            item["Attack Type"],
            item["Severity"],
            item["Reason"]
        ))

    conn.commit()
    conn.close()


def get_analysis_history():
    conn = get_connection()
    df = pd.read_sql_query(
        "SELECT * FROM analyses ORDER BY id DESC",
        conn
    )
    conn.close()
    return df


def get_detection_history():
    conn = get_connection()
    df = pd.read_sql_query(
        "SELECT * FROM detections ORDER BY id DESC",
        conn
    )
    conn.close()
    return df


def clear_history():
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("DELETE FROM detections")
    cursor.execute("DELETE FROM analyses")
    conn.commit()
    conn.close()


initialize_database()

# ==========================================
# CUSTOM DESIGN
# ==========================================

st.markdown("""
<style>

.stApp {
    background-color: #081525;
    color: #FFFFFF;
}

.block-container {
    padding-top: 2rem;
    padding-bottom: 3rem;
    max-width: 1400px;
}

[data-testid="stSidebar"] {
    background-color: #10243B;
}

[data-testid="stSidebar"] * {
    color: white !important;
}

h1, h2, h3, h4, p, label {
    color: #FFFFFF;
}

.header-box {
    background: linear-gradient(120deg, #123456, #176B9B);
    border: 1px solid #317BA9;
    border-radius: 16px;
    padding: 25px;
    margin-bottom: 25px;
}

.header-box h1 {
    color: white !important;
    font-size: 30px;
    margin-bottom: 8px;
}

.header-box p {
    color: #D8EAF7 !important;
    font-size: 15px;
}

[data-testid="stMetric"] {
    background: #142B45;
    border: 1px solid #315574;
    border-radius: 14px;
    padding: 18px;
}

[data-testid="stMetricLabel"] {
    color: #B9D5EA !important;
}

[data-testid="stMetricValue"] {
    color: white !important;
}

.stButton > button,
.stDownloadButton > button {
    background-color: #1769AA;
    color: white;
    border: none;
    border-radius: 9px;
    font-weight: bold;
    padding: 10px 18px;
}

.stButton > button:hover,
.stDownloadButton > button:hover {
    background-color: #2388CF;
    color: white;
}

[data-testid="stFileUploader"] {
    background: #142B45;
    border: 1px dashed #4A91C0;
    border-radius: 12px;
    padding: 15px;
}

[data-testid="stAlert"] {
    background: #142B45;
    border-radius: 12px;
}

.section-title {
    color: #65C5FF;
    font-size: 22px;
    font-weight: bold;
    margin-top: 20px;
    margin-bottom: 15px;
}

hr {
    border-color: #294764;
}

.footer {
    text-align: center;
    color: #AFC8DC;
    border-top: 1px solid #294764;
    padding: 20px;
    margin-top: 40px;
}

</style>
""", unsafe_allow_html=True)

# ==========================================
# HEADER
# ==========================================

st.markdown("""
<div class="header-box">
    <h1>🛡️ CLOUD SECURITY CENTER</h1>
    <p>
        Intelligent Security Monitoring and
        Intrusion Detection System
    </p>
    <p>Analyze logs • Detect threats • Monitor suspicious IPs</p>
</div>
""", unsafe_allow_html=True)

# ==========================================
# SIDEBAR
# ==========================================

st.sidebar.title("🛡️ SECURITY CENTER")
st.sidebar.markdown("---")

page = st.sidebar.radio(
    "NAVIGATION",
    [
        "Dashboard",
        "Attack History",
        "About System"
    ]
)

st.sidebar.markdown("---")
st.sidebar.subheader("SYSTEM STATUS")
st.sidebar.success("Application Online")
st.sidebar.caption("Cloud-Based Cyber Security Project")

if "current_result" not in st.session_state:
    st.session_state.current_result = None

# ==========================================
# LOG ANALYSIS ENGINE
# ==========================================

IP_PATTERN = re.compile(
    r'(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])'
)

FAILED_PATTERNS = [
    "failed password",
    "failed publickey",
    "authentication failure",
    "invalid user"
]

SUCCESS_PATTERNS = [
    "accepted password",
    "accepted publickey"
]


def extract_ip(line):
    candidates = IP_PATTERN.findall(line)

    for candidate in candidates:
        try:
            ipaddress.ip_address(candidate)
            return candidate
        except ValueError:
            continue

    return None


def extract_username(line):
    patterns = [
        r"Failed password for (?:invalid user )?(\S+) from",
        r"Invalid user (\S+) from",
        r"Accepted (?:password|publickey) for (\S+) from",
        r"user=(\S+)"
    ]

    for pattern in patterns:
        match = re.search(pattern, line, re.IGNORECASE)
        if match:
            return match.group(1).strip()

    return "Unknown"


def analyze_logs(content, threshold):
    lines = content.splitlines()

    ip_data = defaultdict(lambda: {
        "failed": 0,
        "successful": 0,
        "users": set()
    })

    for line in lines:
        lower_line = line.lower()
        ip = extract_ip(line)

        if not ip:
            continue

        username = extract_username(line)

        is_failed = any(
            pattern in lower_line
            for pattern in FAILED_PATTERNS
        )

        is_success = any(
            pattern in lower_line
            for pattern in SUCCESS_PATTERNS
        )

        if is_failed:
            ip_data[ip]["failed"] += 1
            if username != "Unknown":
                ip_data[ip]["users"].add(username)

        elif is_success:
            ip_data[ip]["successful"] += 1

    rows = []
    detections = []

    for ip, data in ip_data.items():
        failed = data["failed"]
        successful = data["successful"]
        unique_users = len(data["users"])

        attack_type = "Normal Activity"
        severity = "Low"
        reason = "No suspicious login pattern detected."
        suspicious = False

        if failed >= threshold and unique_users >= 3:
            attack_type = "Password Spraying"
            severity = "High"
            reason = (
                f"{failed} failed attempts involving "
                f"{unique_users} different usernames."
            )
            suspicious = True

        elif failed >= threshold:
            attack_type = "Brute Force"
            reason = (
                f"{failed} failed login attempts "
                f"reached the threshold of {threshold}."
            )
            suspicious = True

            if failed >= 20:
                severity = "Critical"
            elif failed >= 10:
                severity = "High"
            else:
                severity = "Medium"

        row = {
            "IP Address": ip,
            "Failed Attempts": failed,
            "Successful Logins": successful,
            "Unique Users": unique_users,
            "Attack Type": attack_type,
            "Severity": severity,
            "Status": "Suspicious" if suspicious else "Normal"
        }

        rows.append(row)

        if suspicious:
            detections.append({
                "IP Address": ip,
                "Failed Attempts": failed,
                "Successful Logins": successful,
                "Unique Users": unique_users,
                "Attack Type": attack_type,
                "Severity": severity,
                "Reason": reason
            })

    result_df = pd.DataFrame(rows)

    if not result_df.empty:
        result_df = result_df.sort_values(
            by="Failed Attempts",
            ascending=False
        )

    return {
        "data": result_df,
        "detections": detections,
        "total_lines": len(lines),
        "failed": sum(x["failed"] for x in ip_data.values()),
        "successful": sum(x["successful"] for x in ip_data.values()),
        "suspicious": len(detections)
    }

# ==========================================
# DASHBOARD PAGE
# ==========================================

if page == "Dashboard":

    st.markdown(
        '<div class="section-title">📊 SECURITY DASHBOARD</div>',
        unsafe_allow_html=True
    )

    st.write(
        "Upload a login log file to detect suspicious activities "
        "and analyze IP addresses."
    )

    col1, col2 = st.columns([2, 1])

    with col1:
        uploaded_file = st.file_uploader(
            "Upload Log File",
            type=["txt", "log"]
        )

    with col2:
        threshold = st.slider(
            "Detection Threshold",
            min_value=3,
            max_value=20,
            value=5,
            help="Minimum failed login attempts required for detection."
        )

    if st.button("🔍 ANALYZE LOG FILE", use_container_width=True):

        if uploaded_file is None:
            st.warning("Please upload a log file first.")

        else:
            try:
                content = uploaded_file.getvalue().decode(
                    "utf-8",
                    errors="replace"
                )

                result = analyze_logs(content, threshold)

                save_analysis(
                    uploaded_file.name,
                    result["total_lines"],
                    result["failed"],
                    result["successful"],
                    result["detections"]
                )

                st.session_state.current_result = result
                st.success("Log file analyzed and results saved successfully!")

            except Exception as error:
                st.error(f"Analysis failed: {error}")

    result = st.session_state.current_result

    if result is not None:

        st.markdown("---")
        st.markdown(
            '<div class="section-title">📈 ANALYSIS OVERVIEW</div>',
            unsafe_allow_html=True
        )

        c1, c2, c3, c4 = st.columns(4)

        c1.metric("TOTAL LOG LINES", result["total_lines"])
        c2.metric("FAILED ATTEMPTS", result["failed"])
        c3.metric("SUCCESSFUL LOGINS", result["successful"])
        c4.metric("SUSPICIOUS IPs", result["suspicious"])

        st.markdown("---")
        st.markdown(
            '<div class="section-title">🚨 SECURITY ALERTS</div>',
            unsafe_allow_html=True
        )

        if result["detections"]:

            for item in result["detections"]:

                message = (
                    f"IP: {item['IP Address']} | "
                    f"Attack: {item['Attack Type']} | "
                    f"Failed Attempts: {item['Failed Attempts']} | "
                    f"Severity: {item['Severity']}"
                )

                if item["Severity"] == "Critical":
                    st.error("🔴 " + message)
                elif item["Severity"] == "High":
                    st.error("🟠 " + message)
                else:
                    st.warning("🟡 " + message)

                st.caption(item["Reason"])

        else:
            st.success("No suspicious IP addresses detected.")

        st.markdown("---")
        st.markdown(
            '<div class="section-title">🌐 IP ADDRESS ANALYSIS</div>',
            unsafe_allow_html=True
        )

        if not result["data"].empty:

            st.dataframe(
                result["data"],
                use_container_width=True,
                hide_index=True
            )

            st.markdown("---")
            st.markdown(
                '<div class="section-title">📊 FAILED LOGIN CHART</div>',
                unsafe_allow_html=True
            )

            chart_data = result["data"].set_index("IP Address")[
                "Failed Attempts"
            ]

            st.bar_chart(chart_data)

            st.markdown("---")
            st.markdown(
                '<div class="section-title">📥 DOWNLOAD SECURITY REPORT</div>',
                unsafe_allow_html=True
            )

            csv_data = result["data"].to_csv(
                index=False
            ).encode("utf-8-sig")

            st.download_button(
                "⬇️ Download CSV Report",
                data=csv_data,
                file_name="security_analysis_report.csv",
                mime="text/csv",
                use_container_width=True
            )

        else:
            st.info("No IP addresses found in the uploaded file.")

    else:
        st.info(
            "Upload a .txt or .log file, choose a detection threshold, "
            "then click Analyze Log File."
        )

# ==========================================
# ATTACK HISTORY PAGE
# ==========================================

elif page == "Attack History":

    st.markdown(
        '<div class="section-title">🚨 ATTACK HISTORY</div>',
        unsafe_allow_html=True
    )

    st.write("Previously saved analysis records and security detections.")

    history = get_analysis_history()
    detections = get_detection_history()

    if not history.empty:

        st.subheader("Analysis Records")
        st.dataframe(
            history,
            use_container_width=True,
            hide_index=True
        )

        st.subheader("Detected Threats")

        if not detections.empty:
            st.dataframe(
                detections,
                use_container_width=True,
                hide_index=True
            )
        else:
            st.info("No suspicious activities have been recorded.")

        st.download_button(
            "⬇️ Download Attack History",
            data=detections.to_csv(index=False).encode("utf-8-sig"),
            file_name="attack_history.csv",
            mime="text/csv"
        )

        st.markdown("---")

        if st.button("🗑️ Clear All History"):
            clear_history()
            st.session_state.current_result = None
            st.success("History cleared successfully.")
            st.rerun()

    else:
        st.info("No analysis history available yet.")

# ==========================================
# ABOUT SYSTEM PAGE
# ==========================================

elif page == "About System":

    st.markdown(
        '<div class="section-title">ℹ️ ABOUT THE SYSTEM</div>',
        unsafe_allow_html=True
    )

    st.markdown("""
    ## 🛡️ Cloud-Based Intrusion Detection System

    This application is designed to analyze security log files
    and identify suspicious login activities.

    ### Main Features

    - Log file analysis.
    - Failed and successful login detection.
    - Brute Force attack indicators.
    - Password Spraying indicators.
    - Suspicious IP identification.
    - Severity classification.
    - Security dashboard and charts.
    - SQLite analysis history.
    - CSV report generation.

    ### Detection Logic

    An IP address is classified as suspicious when its failed
    login attempts reach the configured threshold.

    Password Spraying is indicated when repeated failed attempts
    involve multiple different usernames.

    ### Technologies

    - Python
    - Streamlit
    - Pandas
    - SQLite
    - Regular Expressions
    - GitHub
    - Streamlit Community Cloud

    ### Current Limitations

    - The system analyzes uploaded log files only.
    - It does not monitor live network traffic.
    - It does not automatically block IP addresses.
    - Detection rules are based on configured thresholds.

    ### Future Enhancements

    - Real-time log monitoring.
    - Machine Learning detection.
    - Firewall integration.
    - Advanced threat intelligence.
    """)

# ==========================================
# FOOTER
# ==========================================

st.markdown("""
<div class="footer">
    Cloud Security Center | Cyber Security Project
    <br>
    Intelligent Log Analysis and Intrusion Detection
</div>
""", unsafe_allow_html=True)
