"""Database schema definitions for MongoDB."""
from typing import Dict, List, Any, Optional
from datetime import datetime
from pymongo import MongoClient
from backend.config import Config
from backend.utils.logger import setup_logger

logger = setup_logger(__name__)

class DatabaseSchema:
    """Database schema and operations."""
    
    def __init__(self):
        self.client = None
        self.db = None
        self.connect()
    
    def connect(self):
        """Connect to MongoDB."""
        try:
            self.client = MongoClient(Config.MONGODB_URI)
            self.db = self.client[Config.MONGODB_DB]
            logger.info(f"Connected to MongoDB: {Config.MONGODB_DB}")
        except Exception as e:
            logger.warning(f"Could not connect to MongoDB: {e}. Using in-memory storage.")
    
    def create_collections(self):
        """Create database collections with indexes."""
        if not self.db:
            return
        
        try:
            # Alerts collection
            alerts = self.db.alerts
            alerts.create_index([("alert_id", 1)], unique=True)
            alerts.create_index([("timestamp", -1)])
            alerts.create_index([("severity", 1)])
            alerts.create_index([("threat_score", -1)])
            alerts.create_index([("incident_id", 1)])
            
            # Incidents collection
            incidents = self.db.incidents
            incidents.create_index([("incident_id", 1)], unique=True)
            incidents.create_index([("start_time", -1)])
            incidents.create_index([("max_severity", 1)])
            
            # Threat Intelligence collection
            ti = self.db.threat_intelligence
            ti.create_index([("indicator", 1), ("type", 1)], unique=True)
            ti.create_index([("is_malicious", 1)])
            
            logger.info("Database collections created successfully")
        except Exception as e:
            logger.error(f"Error creating collections: {e}")

# Schema definitions for reference
ALERT_SCHEMA = {
    "alert_id": str,
    "timestamp": datetime,
    "log_type": str,
    "severity": str,  # Low, Medium, High, Critical
    "threat_score": float,  # 0.0 - 1.0
    "incident_id": Optional[str],
    "src_ip": Optional[str],
    "dst_ip": Optional[str],
    "port": Optional[int],
    "user": Optional[str],
    "event_id": Optional[str],
    "message": Optional[str],
    "raw": Optional[str],
    "ti_data": Optional[Dict[str, Any]],
    "created_at": datetime,
    "updated_at": Optional[datetime]
}

INCIDENT_SCHEMA = {
    "incident_id": str,
    "alert_count": int,
    "start_time": datetime,
    "end_time": datetime,
    "duration_minutes": float,
    "max_severity": str,
    "avg_threat_score": float,
    "unique_src_ips": int,
    "unique_dst_ips": int,
    "alert_ids": List[str],
    "created_at": datetime
}

THREAT_INTELLIGENCE_SCHEMA = {
    "indicator": str,
    "type": str,  # ip, domain, hash
    "is_malicious": bool,
    "threat_types": List[str],
    "confidence": float,
    "sources": List[str],
    "first_seen": datetime,
    "last_seen": datetime,
    "created_at": datetime
}

