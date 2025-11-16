"""Streamlit frontend dashboard for Security Triage System."""
import streamlit as st
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import requests
from datetime import datetime, timedelta
import json

# Page configuration
st.set_page_config(
    page_title="Security Triage System",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)

# API Configuration
API_BASE_URL = "http://localhost:5000/api"

# Custom CSS
st.markdown("""
    <style>
    .main-header {
        font-size: 2.5rem;
        font-weight: bold;
        color: #1f77b4;
        text-align: center;
        margin-bottom: 2rem;
    }
    .metric-card {
        background-color: #f0f2f6;
        padding: 1rem;
        border-radius: 0.5rem;
        border-left: 4px solid #1f77b4;
    }
    .alert-critical { border-left-color: #d62728 !important; }
    .alert-high { border-left-color: #ff7f0e !important; }
    .alert-medium { border-left-color: #ffbb78 !important; }
    .alert-low { border-left-color: #2ca02c !important; }
    </style>
""", unsafe_allow_html=True)

@st.cache_data(ttl=30)
def fetch_alerts(severity=None, limit=100):
    """Fetch alerts from API."""
    try:
        params = {'limit': limit}
        if severity:
            params['severity'] = severity
        response = requests.get(f"{API_BASE_URL}/alerts", params=params, timeout=5)
        if response.status_code == 200:
            return response.json()
        return {'alerts': [], 'total': 0}
    except Exception as e:
        st.error(f"Error fetching alerts: {e}")
        return {'alerts': [], 'total': 0}

@st.cache_data(ttl=30)
def fetch_stats():
    """Fetch statistics from API."""
    try:
        response = requests.get(f"{API_BASE_URL}/stats", timeout=5)
        if response.status_code == 200:
            return response.json()
        return {}
    except Exception as e:
        st.error(f"Error fetching stats: {e}")
        return {}

@st.cache_data(ttl=60)
def fetch_incidents():
    """Fetch incidents from API."""
    try:
        response = requests.get(f"{API_BASE_URL}/incidents", timeout=5)
        if response.status_code == 200:
            return response.json()
        return {'incidents': [], 'total': 0}
    except Exception as e:
        st.error(f"Error fetching incidents: {e}")
        return {'incidents': [], 'total': 0}

def main_dashboard():
    """Main dashboard view."""
    st.markdown('<div class="main-header">🛡️ Security Triage System Dashboard</div>', unsafe_allow_html=True)
    
    # Fetch statistics
    stats = fetch_stats()
    
    # Metrics row
    col1, col2, col3, col4, col5 = st.columns(5)
    
    with col1:
        st.metric("Total Alerts", stats.get('total_alerts', 0))
    with col2:
        st.metric("Total Incidents", stats.get('total_incidents', 0))
    with col3:
        st.metric("Critical", stats.get('severity_distribution', {}).get('Critical', 0), delta=None)
    with col4:
        st.metric("High", stats.get('severity_distribution', {}).get('High', 0), delta=None)
    with col5:
        st.metric("24h Alerts", stats.get('recent_alerts_24h', 0))
    
    st.divider()
    
    # Severity distribution chart
    col1, col2 = st.columns(2)
    
    with col1:
        st.subheader("Severity Distribution")
        severity_dist = stats.get('severity_distribution', {})
        if severity_dist:
            fig = px.pie(
                values=list(severity_dist.values()),
                names=list(severity_dist.keys()),
                color_discrete_map={
                    'Critical': '#d62728',
                    'High': '#ff7f0e',
                    'Medium': '#ffbb78',
                    'Low': '#2ca02c'
                }
            )
            st.plotly_chart(fig, use_container_width=True)
        else:
            st.info("No severity data available")
    
    with col2:
        st.subheader("Recent Alert Trend")
        # Fetch recent alerts
        alerts_data = fetch_alerts(limit=50)
        alerts = alerts_data.get('alerts', [])
        
        if alerts:
            df = pd.DataFrame(alerts)
            if 'timestamp' in df.columns:
                df['timestamp'] = pd.to_datetime(df['timestamp'], errors='coerce')
                df['hour'] = df['timestamp'].dt.floor('H')
                hourly_counts = df.groupby('hour').size().reset_index(name='count')
                
                fig = px.line(hourly_counts, x='hour', y='count', title='Alerts per Hour')
                st.plotly_chart(fig, use_container_width=True)
            else:
                st.info("No timestamp data available")
        else:
            st.info("No recent alerts")
    
    # Recent alerts table
    st.subheader("Recent Alerts")
    severity_filter = st.selectbox("Filter by Severity", ["All", "Critical", "High", "Medium", "Low"])
    
    filter_severity = severity_filter if severity_filter != "All" else None
    alerts_data = fetch_alerts(severity=filter_severity, limit=20)
    alerts = alerts_data.get('alerts', [])
    
    if alerts:
        df = pd.DataFrame(alerts)
        display_cols = ['alert_id', 'severity', 'threat_score', 'timestamp', 'log_type']
        available_cols = [col for col in display_cols if col in df.columns]
        
        # Format display
        display_df = df[available_cols].copy()
        if 'threat_score' in display_df.columns:
            display_df['threat_score'] = display_df['threat_score'].apply(lambda x: f"{x:.3f}" if isinstance(x, (int, float)) else x)
        
        st.dataframe(display_df, use_container_width=True, hide_index=True)
    else:
        st.info("No alerts found")

def alerts_list():
    """Alerts list view."""
    st.header("📋 Alerts List")
    
    # Filters
    col1, col2, col3 = st.columns(3)
    with col1:
        severity_filter = st.selectbox("Severity", ["All", "Critical", "High", "Medium", "Low"])
    with col2:
        limit = st.slider("Results per page", 10, 100, 50)
    with col3:
        st.write("")  # Spacing
    
    filter_severity = severity_filter if severity_filter != "All" else None
    alerts_data = fetch_alerts(severity=filter_severity, limit=limit)
    alerts = alerts_data.get('alerts', [])
    
    st.metric("Total Alerts", alerts_data.get('total', 0))
    
    if alerts:
        for alert in alerts:
            severity = alert.get('severity', 'Unknown')
            alert_id = alert.get('alert_id', 'N/A')
            threat_score = alert.get('threat_score', 0)
            timestamp = alert.get('timestamp', 'N/A')
            
            severity_class = f"alert-{severity.lower()}"
            
            with st.expander(f"{severity} | {alert_id} | Score: {threat_score:.3f} | {timestamp}"):
                st.json(alert)
    else:
        st.info("No alerts found")

def alert_details():
    """Alert details view."""
    st.header("🔍 Alert Details")
    
    alert_id = st.text_input("Enter Alert ID", placeholder="ALERT-000001")
    
    if alert_id:
        try:
            response = requests.get(f"{API_BASE_URL}/alerts/{alert_id}", timeout=5)
            if response.status_code == 200:
                alert = response.json()
                
                col1, col2 = st.columns(2)
                with col1:
                    st.metric("Alert ID", alert.get('alert_id', 'N/A'))
                    st.metric("Severity", alert.get('severity', 'N/A'))
                with col2:
                    st.metric("Threat Score", f"{alert.get('threat_score', 0):.3f}")
                    st.metric("Log Type", alert.get('log_type', 'N/A'))
                
                st.subheader("Full Alert Data")
                st.json(alert)
                
                # Threat Intelligence Data
                if 'ti_data' in alert and alert['ti_data']:
                    st.subheader("Threat Intelligence")
                    st.json(alert['ti_data'])
            else:
                st.error(f"Alert not found: {alert_id}")
        except Exception as e:
            st.error(f"Error fetching alert: {e}")

def severity_stats():
    """Severity statistics view."""
    st.header("📊 Severity Statistics")
    
    stats = fetch_stats()
    severity_dist = stats.get('severity_distribution', {})
    
    if severity_dist:
        col1, col2 = st.columns(2)
        
        with col1:
            # Bar chart
            fig = px.bar(
                x=list(severity_dist.keys()),
                y=list(severity_dist.values()),
                labels={'x': 'Severity', 'y': 'Count'},
                color=list(severity_dist.keys()),
                color_discrete_map={
                    'Critical': '#d62728',
                    'High': '#ff7f0e',
                    'Medium': '#ffbb78',
                    'Low': '#2ca02c'
                }
            )
            st.plotly_chart(fig, use_container_width=True)
        
        with col2:
            # Statistics table
            df = pd.DataFrame([
                {'Severity': k, 'Count': v, 'Percentage': f"{(v/sum(severity_dist.values())*100):.1f}%"}
                for k, v in severity_dist.items()
            ])
            st.dataframe(df, use_container_width=True, hide_index=True)
    else:
        st.info("No severity statistics available")

def ti_reports():
    """Threat Intelligence reports view."""
    st.header("🔐 Threat Intelligence Reports")
    
    st.subheader("Check Indicator")
    indicator_type = st.selectbox("Indicator Type", ["ip", "domain", "hash"])
    indicator = st.text_input("Indicator", placeholder="192.168.1.1")
    
    if st.button("Check"):
        if indicator:
            try:
                response = requests.post(
                    f"{API_BASE_URL}/ti/check",
                    json={'type': indicator_type, 'indicator': indicator},
                    timeout=5
                )
                if response.status_code == 200:
                    result = response.json()
                    st.success("Threat Intelligence Check Complete")
                    
                    col1, col2 = st.columns(2)
                    with col1:
                        st.metric("Is Malicious", "Yes" if result.get('is_malicious') else "No")
                    with col2:
                        st.metric("Confidence", f"{result.get('confidence', 0):.2f}")
                    
                    st.subheader("Details")
                    st.json(result)
                else:
                    st.error("Error checking indicator")
            except Exception as e:
                st.error(f"Error: {e}")
        else:
            st.warning("Please enter an indicator")
    
    # Local TI database info
    st.subheader("Local Threat Intelligence Database")
    st.info("""
    The system maintains a local TI database with known malicious indicators.
    This can be extended to integrate with external TI feeds.
    """)

def correlated_incidents():
    """Correlated incidents view."""
    st.header("🔗 Correlated Incidents")
    
    incidents_data = fetch_incidents()
    incidents = incidents_data.get('incidents', [])
    
    st.metric("Total Incidents", incidents_data.get('total', 0))
    
    if incidents:
        for incident in incidents:
            incident_id = incident.get('incident_id', 'N/A')
            alert_count = incident.get('alert_count', 0)
            max_severity = incident.get('max_severity', 'Unknown')
            avg_score = incident.get('avg_threat_score', 0)
            start_time = incident.get('start_time', 'N/A')
            
            with st.expander(f"{incident_id} | {max_severity} | {alert_count} alerts | Avg Score: {avg_score:.3f}"):
                col1, col2 = st.columns(2)
                with col1:
                    st.write(f"**Start Time:** {start_time}")
                    st.write(f"**End Time:** {incident.get('end_time', 'N/A')}")
                    st.write(f"**Duration:** {incident.get('duration_minutes', 0):.1f} minutes")
                with col2:
                    st.write(f"**Unique Source IPs:** {incident.get('unique_src_ips', 0)}")
                    st.write(f"**Unique Destination IPs:** {incident.get('unique_dst_ips', 0)}")
                    st.write(f"**Average Threat Score:** {avg_score:.3f}")
                
                # Fetch related alerts
                alert_ids = incident.get('alert_ids', [])
                if alert_ids:
                    st.subheader("Related Alerts")
                    related_alerts = [a for a in fetch_alerts(limit=1000).get('alerts', []) 
                                    if a.get('alert_id') in [aid for aid in alert_ids]]
                    if related_alerts:
                        df = pd.DataFrame(related_alerts)
                        display_cols = ['alert_id', 'severity', 'threat_score', 'timestamp']
                        available_cols = [col for col in display_cols if col in df.columns]
                        st.dataframe(df[available_cols], use_container_width=True, hide_index=True)
    else:
        st.info("No incidents found")

def log_ingestion():
    """Log ingestion interface."""
    st.header("📥 Log Ingestion")
    
    log_format = st.selectbox("Log Format", ["auto", "windows", "linux", "firewall", "json"])
    
    log_input = st.text_area(
        "Enter Logs (one per line)",
        height=200,
        placeholder="Paste logs here, one per line..."
    )
    
    if st.button("Ingest Logs"):
        if log_input:
            logs = [line.strip() for line in log_input.split('\n') if line.strip()]
            
            try:
                response = requests.post(
                    f"{API_BASE_URL}/logs/ingest",
                    json={'logs': logs, 'format': log_format},
                    timeout=30
                )
                if response.status_code == 201:
                    result = response.json()
                    st.success(f"✅ Successfully ingested {result.get('alerts_created', 0)} alerts")
                    st.json(result)
                else:
                    st.error(f"Error ingesting logs: {response.json()}")
            except Exception as e:
                st.error(f"Error: {e}")
        else:
            st.warning("Please enter logs to ingest")

# Sidebar navigation
st.sidebar.title("🛡️ Security Triage")
page = st.sidebar.selectbox(
    "Navigate",
    [
        "Dashboard",
        "Alerts List",
        "Alert Details",
        "Severity Stats",
        "TI Reports",
        "Correlated Incidents",
        "Log Ingestion"
    ]
)

# Route to selected page
if page == "Dashboard":
    main_dashboard()
elif page == "Alerts List":
    alerts_list()
elif page == "Alert Details":
    alert_details()
elif page == "Severity Stats":
    severity_stats()
elif page == "TI Reports":
    ti_reports()
elif page == "Correlated Incidents":
    correlated_incidents()
elif page == "Log Ingestion":
    log_ingestion()

# Footer
st.sidebar.markdown("---")
st.sidebar.markdown("**Security Triage System**")
st.sidebar.markdown("AI-Powered Threat Detection")

