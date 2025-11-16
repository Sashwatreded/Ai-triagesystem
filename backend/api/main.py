"""Main API application using Flask."""
from flask import Flask, request, jsonify
from flask_cors import CORS
import pandas as pd
from datetime import datetime
from typing import Dict, List, Any
import os
import sys

# Add parent directory to path
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from backend.config import Config
from backend.preprocessing.log_parser import LogParser
from backend.preprocessing.feature_extractor import FeatureExtractor
from backend.ml.threat_detector import ThreatDetector
from backend.ml.alert_correlator import AlertCorrelator
from backend.models.threat_intelligence import ThreatIntelligence
from backend.utils.logger import setup_logger

logger = setup_logger(__name__)

app = Flask(__name__)
CORS(app)

# Initialize components
log_parser = LogParser()
feature_extractor = FeatureExtractor()
threat_detector = ThreatDetector()
alert_correlator = AlertCorrelator()
ti_engine = ThreatIntelligence()

# In-memory storage for demo (would use database in production)
alerts_storage = []
incidents_storage = []

@app.route('/health', methods=['GET'])
def health():
    """Health check endpoint."""
    return jsonify({
        'status': 'healthy',
        'timestamp': datetime.now().isoformat()
    })

@app.route('/api/logs/ingest', methods=['POST'])
def ingest_logs():
    """Ingest security logs."""
    try:
        data = request.get_json()
        
        if not data:
            return jsonify({'error': 'No data provided'}), 400
        
        logs = data.get('logs', [])
        log_format = data.get('format', 'auto')
        
        if not logs:
            return jsonify({'error': 'No logs provided'}), 400
        
        # Parse logs
        parsed_logs = []
        for log_line in logs:
            parsed = log_parser.parse_log(log_line, log_format)
            if parsed:
                parsed_logs.append(parsed)
        
        if not parsed_logs:
            return jsonify({'error': 'No valid logs parsed'}), 400
        
        # Normalize to DataFrame
        df = log_parser.normalize_logs(parsed_logs)
        
        # Extract features
        features = feature_extractor.extract_all_features(df)
        
        # Predict threat scores
        if not features.empty:
            threat_scores = threat_detector.predict_threat_score(features)
            severities = threat_detector.classify_severity(threat_scores)
            
            df['threat_score'] = threat_scores
            df['severity'] = severities
        else:
            df['threat_score'] = 0.5
            df['severity'] = 'Low'
        
        # Enrich with threat intelligence
        alerts = []
        for idx, row in df.iterrows():
            alert = row.to_dict()
            enriched = ti_engine.enrich_alert(alert)
            enriched['alert_id'] = f"ALERT-{len(alerts_storage) + len(alerts) + 1:06d}"
            enriched['created_at'] = datetime.now().isoformat()
            alerts.append(enriched)
        
        # Store alerts
        alerts_storage.extend(alerts)
        
        # Correlate alerts
        alerts_df = pd.DataFrame(alerts)
        if not alerts_df.empty and 'timestamp' in alerts_df.columns:
            correlated = alert_correlator.correlate_alerts(alerts_df)
            incidents = alert_correlator.generate_incident_summary(correlated)
            
            # Store unique incidents
            existing_incident_ids = {inc['incident_id'] for inc in incidents_storage}
            new_incidents = [inc for inc in incidents if inc['incident_id'] not in existing_incident_ids]
            incidents_storage.extend(new_incidents)
        
        return jsonify({
            'status': 'success',
            'alerts_created': len(alerts),
            'alerts': alerts[:10],  # Return first 10
            'total_alerts': len(alerts_storage)
        }), 201
        
    except Exception as e:
        logger.error(f"Error ingesting logs: {e}")
        return jsonify({'error': str(e)}), 500

@app.route('/api/alerts', methods=['GET'])
def get_alerts():
    """Get all alerts with optional filtering."""
    try:
        severity = request.args.get('severity')
        limit = int(request.args.get('limit', 100))
        offset = int(request.args.get('offset', 0))
        
        filtered_alerts = alerts_storage
        
        if severity:
            filtered_alerts = [a for a in filtered_alerts if a.get('severity') == severity]
        
        # Sort by timestamp (most recent first)
        filtered_alerts.sort(key=lambda x: x.get('timestamp', ''), reverse=True)
        
        paginated = filtered_alerts[offset:offset + limit]
        
        return jsonify({
            'alerts': paginated,
            'total': len(filtered_alerts),
            'limit': limit,
            'offset': offset
        })
    except Exception as e:
        logger.error(f"Error getting alerts: {e}")
        return jsonify({'error': str(e)}), 500

@app.route('/api/alerts/<alert_id>', methods=['GET'])
def get_alert(alert_id):
    """Get specific alert by ID."""
    try:
        alert = next((a for a in alerts_storage if a.get('alert_id') == alert_id), None)
        
        if not alert:
            return jsonify({'error': 'Alert not found'}), 404
        
        return jsonify(alert)
    except Exception as e:
        logger.error(f"Error getting alert: {e}")
        return jsonify({'error': str(e)}), 500

@app.route('/api/incidents', methods=['GET'])
def get_incidents():
    """Get all incidents."""
    try:
        return jsonify({
            'incidents': incidents_storage,
            'total': len(incidents_storage)
        })
    except Exception as e:
        logger.error(f"Error getting incidents: {e}")
        return jsonify({'error': str(e)}), 500

@app.route('/api/incidents/<incident_id>', methods=['GET'])
def get_incident(incident_id):
    """Get specific incident with related alerts."""
    try:
        incident = next((i for i in incidents_storage if i.get('incident_id') == incident_id), None)
        
        if not incident:
            return jsonify({'error': 'Incident not found'}), 404
        
        # Get related alerts
        related_alerts = [a for a in alerts_storage if a.get('incident_id') == incident_id]
        incident['alerts'] = related_alerts
        
        return jsonify(incident)
    except Exception as e:
        logger.error(f"Error getting incident: {e}")
        return jsonify({'error': str(e)}), 500

@app.route('/api/stats', methods=['GET'])
def get_stats():
    """Get statistics about alerts and incidents."""
    try:
        if not alerts_storage:
            return jsonify({
                'total_alerts': 0,
                'total_incidents': 0,
                'severity_distribution': {},
                'recent_alerts_24h': 0
            })
        
        severity_counts = {}
        for alert in alerts_storage:
            severity = alert.get('severity', 'Unknown')
            severity_counts[severity] = severity_counts.get(severity, 0) + 1
        
        # Count recent alerts (last 24 hours)
        now = datetime.now()
        recent_count = sum(1 for a in alerts_storage 
                          if (now - datetime.fromisoformat(a.get('created_at', now.isoformat()))).total_seconds() < 86400)
        
        return jsonify({
            'total_alerts': len(alerts_storage),
            'total_incidents': len(incidents_storage),
            'severity_distribution': severity_counts,
            'recent_alerts_24h': recent_count
        })
    except Exception as e:
        logger.error(f"Error getting stats: {e}")
        return jsonify({'error': str(e)}), 500

@app.route('/api/ti/check', methods=['POST'])
def check_threat_intelligence():
    """Check indicator against threat intelligence."""
    try:
        data = request.get_json()
        indicator_type = data.get('type', 'ip')
        indicator = data.get('indicator')
        
        if not indicator:
            return jsonify({'error': 'No indicator provided'}), 400
        
        if indicator_type == 'ip':
            result = ti_engine.check_ip(indicator)
        elif indicator_type == 'domain':
            result = ti_engine.check_domain(indicator)
        elif indicator_type == 'hash':
            result = ti_engine.check_hash(indicator)
        else:
            return jsonify({'error': 'Invalid indicator type'}), 400
        
        return jsonify(result)
    except Exception as e:
        logger.error(f"Error checking TI: {e}")
        return jsonify({'error': str(e)}), 500

if __name__ == '__main__':
    logger.info("Starting Security Triage API Server")
    app.run(host=Config.API_HOST, port=Config.API_PORT, debug=Config.DEBUG)

