import streamlit as st
import pandas as pd
from supabase import create_client
from datetime import datetime, timezone, timedelta
from collections import Counter

# ---------------- PAGE CONFIG ----------------
st.set_page_config(
    page_title="Cloud-Based SSH Intrusion Detection and Monitoring System",
    page_icon="🛡️",
    layout="wide"
)

# ---------------- DESIGN ----------------
st.markdown("""
<style>
.stApp {
    background: #081525;
    color: #ffffff;
}
[data-testid="stHeader"] {
    background: #081525;
}
h1, h2, h3, p, label, span, div {
    color: #ffffff;
}
.metric-card {
    background: #10243b;
    border: 1px solid #24415f;
    border-radius: 12px;
    padding: 18px;
    margin-bottom: 12px;
}
.metric-label {
    color: #a9bfd5;
    font-size: 14px;
}
.metric-value {
    color: #ffffff;
    font-size: 30px;
    font-weight: bold;
}
.alert-card {
    background: #351c28;
    border-left: 5px solid #ff5252;
    border-radius: 8px;
    padding: 14px;
    margin: 8px 0;
}
.info-card {
    background: #10243b;
    border-left: 5px solid #39a9ff;
    border-radius: 8px;
    padding: 14px;
    margin: 8px 0;
}
div[data-testid="stDataFrame"] {
    background: #10243b;
}
</style>
""", unsafe_allow_html=True)

# ---------------- LOGIN ----------------
if "authenticated" not in st.session_state:
    st.session_state.authenticated = False

st.title("🛡️ Cloud-Based SSH Intrusion Detection and Monitoring System")
st.caption("Live SSH Security Monitoring & Threat Analysis")

if not st.session_state.authenticated:
    st.subheader("Dashboard Login")
    password = st.text_input("Enter Dashboard Password", type="password")

    if st.button("Login", use_container_width=True):
        if password == st.secrets["DASHBOARD_PASSWORD"]:
            st.session_state.authenticated = True
            st.rerun()
        else:
            st.error("Incorrect password")

    st.stop()

# ---------------- DATABASE CONNECTION ----------------
@st.cache_resource
def get_database():
    return create_client(
        st.secrets["SUPABASE_URL"],
        st.secrets["SUPABASE_KEY"]
    )

try:
    db = get_database()
except Exception as error:
    st.error(f"Database connection failed: {error}")
    st.stop()

# ---------------- DATA ----------------
def load_events():
    response = (
        db.table("security_events")
        .select("*")
        .order("event_time", desc=True)
        .limit(2000)
        .execute()
    )
    return pd.DataFrame(response.data or [])

# ---------------- DETECTION ----------------
def analyze_events(data):
    if data.empty:
        return [], pd.DataFrame()

    df = data.copy()
    df["event_time"] = pd.to_datetime(
        df["event_time"], utc=True, errors="coerce"
    )
    df = df.dropna(subset=["event_time"])

    now = datetime.now(timezone.utc)
    recent = df[df["event_time"] >= now - timedelta(minutes=10)]

    alerts = []

    failed = recent[recent["event_type"] == "FAILED_LOGIN"]

    for ip, group in failed.groupby("source_ip"):
        count = len(group)
        usernames = group["username"].dropna().nunique()

        if count >= 5:
            severity = "Critical" if count >= 10 else "High"

            alerts.append({
                "IP Address": ip,
                "Alert": "Brute Force Attack",
                "Failed Attempts": count,
                "Different Usernames": usernames,
                "Severity": severity
            })

        if count >= 5 and usernames >= 3:
            alerts.append({
                "IP Address": ip,
                "Alert": "Possible Password Spraying",
                "Failed Attempts": count,
                "Different Usernames": usernames,
                "Severity": "High"
            })

    successful = recent[recent["event_type"] == "SUCCESS_LOGIN"]

    for ip in successful["source_ip"].dropna().unique():
        failed_before = failed[failed["source_ip"] == ip]

        if not failed_before.empty:
            alerts.append({
                "IP Address": ip,
                "Alert": "Successful Login After Failures",
                "Failed Attempts": len(failed_before),
                "Different Usernames":
                    failed_before["username"].dropna().nunique(),
                "Severity": "High"
            })

    return alerts, df

# ---------------- SIDEBAR ----------------
st.sidebar.title("🛡️ Navigation")
page = st.sidebar.radio(
    "Choose Page",
    ["Live Dashboard", "Threat Investigation", "Event Logs", "About System"]
)

if st.sidebar.button("Logout"):
    st.session_state.authenticated = False
    st.rerun()

st.sidebar.markdown("---")
st.sidebar.caption("Cloud-Based SSH Monitoring System")
st.sidebar.caption("Refresh interval: 5 seconds")

# ---------------- LIVE DASHBOARD ----------------
@st.fragment(run_every="5s")
def live_dashboard():
    st.subheader("📡 Live Security Dashboard")

    try:
        df = load_events()
    except Exception as error:
        st.error(f"Could not load events: {error}")
        return

    if df.empty:
        st.info("Waiting for security events from Ubuntu Collector...")
        return

    alerts, data = analyze_events(df)

    now = datetime.now(timezone.utc)
    last24 = data[
        data["event_time"] >= now - timedelta(hours=24)
    ]

    failed24 = last24[
        last24["event_type"] == "FAILED_LOGIN"
    ]

    success24 = last24[
        last24["event_type"] == "SUCCESS_LOGIN"
    ]

    suspicious_ips = len(set(
        alert["IP Address"] for alert in alerts
    ))

    # Metrics
    c1, c2, c3, c4 = st.columns(4)

    metrics = [
        (c1, "Events in 24 Hours", len(last24)),
        (c2, "Failed Logins", len(failed24)),
        (c3, "Successful Logins", len(success24)),
        (c4, "Suspicious IPs", suspicious_ips)
    ]

    for column, label, value in metrics:
        with column:
            st.markdown(
                f"""<div class="metric-card">
                <div class="metric-label">{label}</div>
                <div class="metric-value">{value}</div>
                </div>""",
                unsafe_allow_html=True
            )

    st.markdown("---")

    # Alerts
    st.subheader("🚨 Threat Detection Alerts")

    if alerts:
        for alert in alerts:
            st.markdown(
                f"""<div class="alert-card">
                <b>{alert['Alert']}</b><br>
                IP: {alert['IP Address']}<br>
                Failed Attempts: {alert['Failed Attempts']}<br>
                Different Usernames: {alert['Different Usernames']}<br>
                Severity: {alert['Severity']}
                </div>""",
                unsafe_allow_html=True
            )
    else:
        st.success("No suspicious SSH activity detected in the last 10 minutes.")

    st.markdown("---")

    # Event distribution
    left, right = st.columns(2)

    with left:
        st.subheader("📊 Event Distribution")
        counts = data["event_type"].value_counts()
        if not counts.empty:
            st.bar_chart(counts)

    with right:
        st.subheader("🌐 Top Source IPs")
        ip_counts = (
            data.groupby("source_ip")
            .size()
            .sort_values(ascending=False)
            .head(10)
        )
        if not ip_counts.empty:
            st.bar_chart(ip_counts)

    st.markdown("---")
    st.subheader("🕒 Latest Security Events")

    display = data.head(20).copy()
    display["event_time"] = display["event_time"].dt.strftime(
        "%Y-%m-%d %H:%M:%S UTC"
    )

    columns = [
        "event_time", "source_ip", "username",
        "event_type", "severity", "source_host"
    ]

    st.dataframe(
        display[columns],
        use_container_width=True,
        hide_index=True
    )

    st.caption(
        f"Last dashboard update: "
        f"{datetime.now().strftime('%H:%M:%S')}"
    )

# ---------------- THREAT INVESTIGATION ----------------
def threat_investigation():
    st.subheader("🔎 Threat Investigation")

    try:
        df = load_events()
    except Exception as error:
        st.error(f"Database error: {error}")
        return

    if df.empty:
        st.info("No events available.")
        return

    alerts, data = analyze_events(df)

    if not alerts:
        st.success("No active threats detected in the last 10 minutes.")
    else:
        st.dataframe(
            pd.DataFrame(alerts),
            use_container_width=True,
            hide_index=True
        )

    ip_list = sorted(
        data["source_ip"].dropna().unique().tolist()
    )

    selected_ip = st.selectbox("Select IP Address", ip_list)

    related = data[data["source_ip"] == selected_ip].copy()

    st.markdown(f"### Investigation: {selected_ip}")
    st.write("Total Events:", len(related))
    st.write(
        "Failed Attempts:",
        len(related[related["event_type"] == "FAILED_LOGIN"])
    )
    st.write(
        "Successful Logins:",
        len(related[related["event_type"] == "SUCCESS_LOGIN"])
    )
    st.write(
        "Usernames:",
        ", ".join(sorted(related["username"].dropna().unique()))
    )

    st.dataframe(
        related.sort_values("event_time", ascending=False),
        use_container_width=True,
        hide_index=True
    )

# ---------------- EVENT LOGS ----------------
def event_logs():
    st.subheader("📋 Complete Event Logs")

    try:
        df = load_events()
    except Exception as error:
        st.error(f"Database error: {error}")
        return

    if df.empty:
        st.info("No logs available.")
        return

    event_types = ["All"] + sorted(
        df["event_type"].dropna().unique().tolist()
    )

    selected = st.selectbox("Filter by Event Type", event_types)

    if selected != "All":
        df = df[df["event_type"] == selected]

    st.write("Records:", len(df))

    st.dataframe(
        df,
        use_container_width=True,
        hide_index=True
    )

    csv = df.to_csv(index=False).encode("utf-8")

    st.download_button(
        "⬇️ Download CSV Report",
        csv,
        "security_events_report.csv",
        "text/csv",
        use_container_width=True
    )

# ---------------- ABOUT ----------------
def about_system():
    st.subheader("ℹ️ About Cloud-Based SSH Intrusion Detection and Monitoring System")

    st.markdown("""
    ### Project Overview
    A cloud-connected SSH security monitoring prototype.

    ### System Architecture
    1. Ubuntu generates SSH authentication logs.
    2. Python Collector reads new SSH events.
    3. Events are sent securely to Supabase.
    4. Streamlit retrieves and displays events.
    5. Detection rules identify suspicious activity.

    ### Detection Rules
    - Brute Force: Five or more failed attempts from one IP
      within ten minutes.
    - Password Spraying: Five or more failures from one IP
      involving at least three usernames.
    - Successful Login After Failures: A successful login
      from an IP that also had failures within the same window.

    ### Important Limitations
    - Monitors SSH authentication logs, not all network traffic.
    - Uses rule-based detection, not machine learning.
    - Does not automatically block attacker IP addresses.
    - The five-attempt threshold is an experimental rule.
    - This is an educational monitoring prototype, not an IPS.
    """)

# ---------------- PAGE ROUTING ----------------
if page == "Live Dashboard":
    live_dashboard()
elif page == "Threat Investigation":
    threat_investigation()
elif page == "Event Logs":
    event_logs()
elif page == "About System":
    about_system()
