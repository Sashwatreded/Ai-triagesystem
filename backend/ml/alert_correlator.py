"""Alert correlation module to group related security events."""
import pandas as pd
from datetime import timedelta
from typing import Dict, List, Any
from collections import defaultdict
from backend.utils.logger import setup_logger

logger = setup_logger(__name__)

class AlertCorrelator:
    """Correlate related security alerts into incidents."""
    
    def __init__(self, time_window_minutes: int = 30, similarity_threshold: float = 0.7):
        self.time_window_minutes = time_window_minutes
        self.similarity_threshold = similarity_threshold
    
    def correlate_alerts(self, alerts: pd.DataFrame) -> pd.DataFrame:
        """Group related alerts into incidents."""
        if alerts.empty:
            return alerts
        
        alerts = alerts.copy()
        alerts['incident_id'] = None
        alerts['timestamp'] = pd.to_datetime(alerts['timestamp'])
        alerts = alerts.sort_values('timestamp')
        
        incident_id_counter = 1
        time_window = timedelta(minutes=self.time_window_minutes)
        
        for idx, alert in alerts.iterrows():
            if pd.notna(alert.get('incident_id')):
                continue
            
            # Start new incident
            incident_id = f"INC-{incident_id_counter:06d}"
            alerts.at[idx, 'incident_id'] = incident_id
            
            # Find related alerts
            related_indices = self._find_related_alerts(alerts, alert, time_window)
            for related_idx in related_indices:
                if pd.isna(alerts.at[related_idx, 'incident_id']):
                    alerts.at[related_idx, 'incident_id'] = incident_id
            
            incident_id_counter += 1
        
        return alerts
    
    def _find_related_alerts(self, alerts: pd.DataFrame, base_alert: pd.Series, time_window: timedelta) -> List[int]:
        """Find alerts related to the base alert."""
        related_indices = []
        base_time = base_alert['timestamp']
        
        # Time window filter
        time_mask = (alerts['timestamp'] >= base_time) & (alerts['timestamp'] <= base_time + time_window)
        candidates = alerts[time_mask]
        
        for idx, candidate in candidates.iterrows():
            if idx == base_alert.name:  # Skip self
                continue
            
            similarity = self._calculate_similarity(base_alert, candidate)
            if similarity >= self.similarity_threshold:
                related_indices.append(idx)
        
        return related_indices
    
    def _calculate_similarity(self, alert1: pd.Series, alert2: pd.Series) -> float:
        """Calculate similarity between two alerts."""
        similarity_score = 0.0
        factors = 0
        
        # IP similarity
        for ip_col in ['src_ip', 'dst_ip', 'ip']:
            if ip_col in alert1.index and ip_col in alert2.index:
                if alert1[ip_col] == alert2[ip_col] and alert1[ip_col]:
                    similarity_score += 0.3
                factors += 0.3
        
        # Port similarity
        if 'port' in alert1.index and 'port' in alert2.index:
            if alert1['port'] == alert2['port']:
                similarity_score += 0.2
            factors += 0.2
        
        # User similarity
        for user_col in ['user', 'User']:
            if user_col in alert1.index and user_col in alert2.index:
                if alert1[user_col] == alert2[user_col] and alert1[user_col]:
                    similarity_score += 0.2
                factors += 0.2
        
        # Event type similarity
        if 'event_id' in alert1.index and 'event_id' in alert2.index:
            if str(alert1['event_id']) == str(alert2['event_id']):
                similarity_score += 0.15
            factors += 0.15
        
        # Severity similarity
        if 'severity' in alert1.index and 'severity' in alert2.index:
            if alert1['severity'] == alert2['severity']:
                similarity_score += 0.15
            factors += 0.15
        
        # Normalize
        if factors > 0:
            similarity_score = similarity_score / factors
        
        return similarity_score
    
    def generate_incident_summary(self, alerts: pd.DataFrame) -> List[Dict[str, Any]]:
        """Generate summary for each incident."""
        if alerts.empty or 'incident_id' not in alerts.columns:
            return []
        
        incidents = []
        grouped = alerts.groupby('incident_id')
        
        for incident_id, group in grouped:
            incident = {
                'incident_id': incident_id,
                'alert_count': len(group),
                'start_time': group['timestamp'].min(),
                'end_time': group['timestamp'].max(),
                'duration_minutes': (group['timestamp'].max() - group['timestamp'].min()).total_seconds() / 60,
                'max_severity': group['severity'].mode().iloc[0] if 'severity' in group.columns else 'Unknown',
                'avg_threat_score': group['threat_score'].mean() if 'threat_score' in group.columns else 0,
                'unique_src_ips': group['src_ip'].nunique() if 'src_ip' in group.columns else 0,
                'unique_dst_ips': group['dst_ip'].nunique() if 'dst_ip' in group.columns else 0,
                'alert_ids': group.index.tolist()
            }
            incidents.append(incident)
        
        return incidents

