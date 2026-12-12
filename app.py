import streamlit as st
import pandas as pd
from supabase import create_client
from datetime import datetime, timedelta, timezone

# ==========================================
# PAGE CONFIG
# ==========================================

st.set_page_config(
    page_title="Cloud IDS | Live Security Center",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)

# ==========================================
# DESIGN
# ==========================================

st.markdown("""
<style>
.stApp {
    background: #071321;
    color: #FFFFFF;
}
.block-container {
    max-width: 1500px;
    padding-top: 2rem;
}
[data-testid="stSidebar"] {
    background: #10243B;
}
[data-testid="stSidebar"] * {
    color: white !important;
}
h1, h2, h3, p, label {
    color: white;
}
.hero {
    background: linear-gradient(120deg,#102B48,#126B9B);
    border: 1px solid #287EAE;
    border-radius: 16px;
    padding: 25px;
    margin-bottom: 20px;
}
.hero h1 {
    color: white;
    margin-bottom: 5px;
}
.hero p {
    color: #D7EAF7;
}
[data-testid="stMetric"] {
    background: #142B45;
    border: 1px solid #315574;
    border-radius: 13px;
    padding: 16px;
}
[data-testid="stMetricLabel"] {
    color: #B9D5EA !important;
}
[data-testid="stMetricValue"] {
    color: white !important;
}
.section-title {
    color: #65C5FF;
    font-size: 21px;
    font-weight: 700;
    margin: 20px 0 12px 0;
}
.stButton button, .stDownloadButton button {
    background: #1769AA;
    color: white;
    border: 0;
    border-radius: 9px;
}
hr {
    border-color: #294764;
}
</style>
""", unsafe_allow_html=True)

# ==========================================
# AUTHENTICATION
# ==========================================

if "authenticated" not in st.session_state:
    st.session_state.authenticated = False

try:
    dashboard_password = st.secrets["DASHBOARD_PASSWORD"]
except Exception:
    st.error(
        "Dashboard password is not configured. "
        "Add DASHBOARD_PASSWORD in Streamlit Cloud Secrets."
    )
    st.stop()

if not st.session_state.authenticated:
    st.markdown("""
    <div class="hero">
        <h1>🛡️ CLOUD SECURITY CENTER</h1>
        <p>Secure access to the live intrusion detection dashboard.</p>
    </div>
    """, unsafe_allow_html=True)

    entered_password = st.text_input(
        "Dashboard Password",
        type="password"
    )

    if st.button("Login", use_container_width=True):
        if entered_password == dashboard_password:
            st.session_state.authenticated = True
            st.rerun()
        else:
            st.error("Incorrect password.")

    st.stop()

# ==========================================
# SUPABASE CONNECTION
# ==========================================

@st.cache_resource
def get_database():
    url = st.secrets["SUPABASE_URL"]
    key = st.secrets["SUPABASE_KEY"]
    return create_client(url, key)

try:
    db = get_database()
except Exception as error:
    st.error(f"Database connection error: {error}")
    st.stop()

# ==========================================
# LOAD EVENTS
# ==========================================

def load_events():
    response = (
        db.table("security_events")
        .select("*")
        .order("event_time", desc=True)
        .limit(2000)
        .execute()
    )

    rows = response.data or []
    df = pd.DataFrame(rows)

    if not df.empty:
        df["event_time"] = pd.to_datetime(
            df["event_time"],
            utc=True,
            errors="coerce"
        )

        df["username"] = df["username"].fillna("Unknown")
        df["source_ip"] = df["source_ip"].fillna("Unknown")

    return df

# ==========================================
# THREAT ANALYSIS
# ==========================================

FAILED_TYPES = [
    "SSH_FAILED_LOGIN"
]

SUCCESS_TYPES = [
    "SSH_SUCCESS_LOGIN"
]


def analyze_threats(df):
    if df.empty:
        return pd.DataFrame()

    now = pd.Timestamp.now(tz="UTC")
    window_start = now - pd.Timedelta(minutes=10)

    recent = df[
        (df["event_time"] >= window_start)
        & (df["source_ip"] != "Unknown")
    ].copy()

    findings = []

    for ip, group in recent.groupby("source_ip"):
        group = group.sort_values("event_time")

        failed = group[
            group["event_type"].isin(FAILED_TYPES)
        ]

        successful = group[
            group["event_type"].isin(SUCCESS_TYPES)
        ]

        failed_count = len(failed)

        usernames = set(
            failed["username"].dropna().astype(str)
        )
        usernames.discard("Unknown")

        success_after_failure = False
        failure_seen = False

        for _, event in group.iterrows():
            if event["event_type"] in FAILED_TYPES:
                failure_seen = True

            if (
                event["event_type"] in SUCCESS_TYPES
                and failure_seen
            ):
                success_after_failure = True

        attack_type = "No detected pattern"
        severity = "Low"
        reason = "No configured detection rule was triggered."

        if failed_count >= 5 and len(usernames) >= 3:
            attack_type = "Password Spraying"
            reason = (
                f"{failed_count} failed attempts involving "
                f"{len(usernames)} different usernames in 10 minutes."
            )
            severity = "Critical" if failed_count >= 20 else "High"

        elif failed_count >= 5:
            attack_type = "Brute Force"
            reason = (
                f"{failed_count} failed login attempts "
                "from the same IP in 10 minutes."
            )

            if failed_count >= 20:
                severity = "Critical"
            elif failed_count >= 10:
                severity = "High"
            else:
                severity = "Medium"

        if success_after_failure:
            if attack_type == "No detected pattern":
                attack_type = "Successful Login After Failures"
            else:
                attack_type += " + Successful Login"

            reason += (
                " A successful login was recorded after "
                "a failed login in the monitoring window."
            )

            if severity == "Low":
                severity = "High"

        if attack_type != "No detected pattern":
            findings.append({
                "IP Address": ip,
                "Failed Attempts": failed_count,
                "Successful Logins": len(successful),
                "Unique Usernames": len(usernames),
                "Attack Type": attack_type,
                "Severity": severity,
                "Reason": reason
            })

    return pd.DataFrame(findings)

# ==========================================
# HEADER AND NAVIGATION
# ==========================================

st.markdown("""
<div class="hero">
    <h1>🛡️ CLOUD SECURITY CENTER</h1>
    <p>
        Live Security Monitoring | Threat Detection |
        SSH Log Analysis
    </p>
</div>
""", unsafe_allow_html=True)

st.sidebar.title("🛡️ SECURITY CENTER")
st.sidebar.success("Dashboard authenticated")

page = st.sidebar.radio(
    "NAVIGATION",
    [
        "Live Dashboard",
        "Threat Investigation",
        "Event Log",
        "About System"
    ]
)

st.sidebar.markdown("---")
st.sidebar.caption("Automatic refresh: every 5 seconds")

if st.sidebar.button("Logout"):
    st.session_state.authenticated = False
    st.rerun()

# ==========================================
# LIVE DASHBOARD
# ==========================================

@st.fragment(run_every="5s")
def live_dashboard():
    st.markdown(
        '<div class="section-title">📊 LIVE SECURITY OVERVIEW</div>',
        unsafe_allow_html=True
    )

    try:
        df = load_events()
    except Exception as error:
        st.error(f"Unable to load events: {error}")
        return

    now = pd.Timestamp.now(tz="UTC")
    last_24h = df[
        df["event_time"] >= now - pd.Timedelta(hours=24)
    ].copy() if not df.empty else df

    threats = analyze_threats(df)

    failed_count = (
        last_24h["event_type"].isin(FAILED_TYPES).sum()
        if not last_24h.empty else 0
    )

    success_count = (
        last_24h["event_type"].isin(SUCCESS_TYPES).sum()
        if not last_24h.empty else 0
    )

    total_events = len(last_24h)
    suspicious_count = len(threats)

    c1, c2, c3, c4 = st.columns(4)

    c1.metric("EVENTS / 24H", total_events)
    c2.metric("FAILED LOGINS / 24H", int(failed_count))
    c3.metric("SUCCESSFUL LOGINS / 24H", int(success_count))
    c4.metric("SUSPICIOUS IPs / 10 MIN", suspicious_count)

    st.caption(
        "The dashboard refreshes every 5 seconds. "
        "Threat correlation uses a rolling 10-minute window."
    )

    st.markdown("---")
    st.markdown(
        '<div class="section-title">🚨 DETECTED THREATS</div>',
        unsafe_allow_html=True
    )

    if threats.empty:
        st.success("No configured threat pattern detected in the last 10 minutes.")
    else:
        for _, threat in threats.iterrows():
            message = (
                f"{threat['Attack Type']} | "
                f"IP: {threat['IP Address']} | "
                f"Severity: {threat['Severity']}"
            )

            if threat["Severity"] == "Critical":
                st.error(message)
            elif threat["Severity"] == "High":
                st.error(message)
            else:
                st.warning(message)

            st.caption(threat["Reason"])

        st.dataframe(
            threats,
            use_container_width=True,
            hide_index=True
        )

    st.markdown("---")
    st.markdown(
        '<div class="section-title">📈 EVENT ACTIVITY</div>',
        unsafe_allow_html=True
    )

    if not last_24h.empty:
        chart = (
            last_24h.assign(
                Hour=last_24h["event_time"].dt.floor("h")
            )
            .groupby(["Hour", "event_type"])
            .size()
            .unstack(fill_value=0)
        )

        st.line_chart(chart)

        st.markdown(
            '<div class="section-title">🕒 LATEST SECURITY EVENTS</div>',
            unsafe_allow_html=True
        )

        display = last_24h[
            [
                "event_time",
                "source_host",
                "source_ip",
                "username",
                "event_type"
            ]
        ].head(30).copy()

        display["event_time"] = (
            display["event_time"].dt.strftime("%Y-%m-%d %H:%M:%S UTC")
        )

        st.dataframe(
            display,
            use_container_width=True,
            hide_index=True
        )

        csv = last_24h.to_csv(index=False).encode("utf-8-sig")

        st.download_button(
            "⬇️ Download 24-hour Event Report",
            data=csv,
            file_name="cloud_ids_events_24h.csv",
            mime="text/csv",
            key="dashboard_download"
        )

    else:
        st.info("No events have been received yet.")

# ==========================================
# THREAT INVESTIGATION
# ==========================================

if page == "Live Dashboard":
    live_dashboard()

elif page == "Threat Investigation":
    st.markdown(
        '<div class="section-title">🔎 THREAT INVESTIGATION</div>',
        unsafe_allow_html=True
    )

    try:
        df = load_events()
        threats = analyze_threats(df)

        if threats.empty:
            st.success("No active threat pattern detected.")
        else:
            selected_ip = st.selectbox(
                "Select suspicious IP",
                threats["IP Address"].tolist()
            )

            selected = threats[
                threats["IP Address"] == selected_ip
            ].iloc[0]

            a, b, c = st.columns(3)
            a.metric("Failed Attempts", int(selected["Failed Attempts"]))
            b.metric("Successful Logins", int(selected["Successful Logins"]))
            c.metric("Unique Usernames", int(selected["Unique Usernames"]))

            st.subheader("Detection Details")
            st.write("**Attack Type:**", selected["Attack Type"])
            st.write("**Severity:**", selected["Severity"])
            st.write("**Reason:**", selected["Reason"])

            related = df[df["source_ip"] == selected_ip].copy()
            related["event_time"] = related["event_time"].dt.strftime(
                "%Y-%m-%d %H:%M:%S UTC"
            )

            st.subheader("Related Events")
            st.dataframe(
                related[
                    [
                        "event_time",
                        "source_host",
                        "username",
                        "event_type",
                        "raw_message"
                    ]
                ],
                use_container_width=True,
                hide_index=True
            )

    except Exception as error:
        st.error(f"Investigation error: {error}")

# ==========================================
# EVENT LOG
# ==========================================

elif page == "Event Log":
    st.markdown(
        '<div class="section-title">📚 SECURITY EVENT LOG</div>',
        unsafe_allow_html=True
    )

    try:
        df = load_events()

        if df.empty:
            st.info("No events received.")
        else:
            event_options = ["All"] + sorted(
                df["event_type"].dropna().unique().tolist()
            )

            selected_type = st.selectbox(
                "Filter by event type",
                event_options
            )

            filtered = df.copy()

            if selected_type != "All":
                filtered = filtered[
                    filtered["event_type"] == selected_type
                ]

            st.write(f"Events displayed: {len(filtered)}")

            st.dataframe(
                filtered,
                use_container_width=True,
                hide_index=True
            )

            st.download_button(
                "⬇️ Download All Events",
                data=filtered.to_csv(index=False).encode("utf-8-sig"),
                file_name="security_event_log.csv",
                mime="text/csv"
            )

    except Exception as error:
        st.error(f"Event log error: {error}")

# ==========================================
# ABOUT
# ==========================================

elif page == "About System":
    st.markdown(
        '<div class="section-title">ℹ️ ABOUT THE SYSTEM</div>',
        unsafe_allow_html=True
    )

    st.markdown("""
    ## Cloud-Based Intrusion Detection System

    This system receives SSH security events from an authorized
    Linux log collector and analyzes them in a cloud database.

    ### Components

    - Linux SSH log collector.
    - Supabase cloud database.
    - Streamlit security dashboard.
    - Threat correlation engine.

    ### Detection Rules

    - Brute Force: at least five failed SSH logins from one IP
      within ten minutes.
    - Password Spraying: at least five failed SSH logins
      involving at least three usernames from one IP
      within ten minutes.
    - Successful Login After Failures: a successful SSH login
      occurs after a failed SSH login from the same IP
      within the analysis window.

    ### Important Limitations

    - Only SSH events recognized by the collector are analyzed.
    - Detection rules are indicators, not proof of an attack.
    - The system does not automatically block IP addresses.
    - Live monitoring requires the Linux collector to remain running.
    """)

st.markdown("---")
st.caption("Cloud IDS | Live SSH Security Monitoring")
