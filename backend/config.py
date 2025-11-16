"""Configuration settings for the security triage system."""
import os
from dotenv import load_dotenv

load_dotenv()

class Config:
    # API Configuration
    API_HOST = os.getenv('API_HOST', '0.0.0.0')
    API_PORT = int(os.getenv('API_PORT', 5000))
    DEBUG = os.getenv('DEBUG', 'False').lower() == 'true'
    
    # Database Configuration
    MONGODB_URI = os.getenv('MONGODB_URI', 'mongodb://localhost:27017/')
    MONGODB_DB = os.getenv('MONGODB_DB', 'security_triage')
    
    # Elasticsearch Configuration
    ELASTICSEARCH_HOST = os.getenv('ELASTICSEARCH_HOST', 'localhost')
    ELASTICSEARCH_PORT = int(os.getenv('ELASTICSEARCH_PORT', 9200))
    
    # ML Model Configuration
    MODEL_PATH = os.getenv('MODEL_PATH', 'models/')
    RANDOM_FOREST_MODEL = 'rf_threat_model.pkl'
    ISOLATION_FOREST_MODEL = 'iso_anomaly_model.pkl'
    
    # Threat Intelligence
    TI_API_URL = os.getenv('TI_API_URL', 'http://localhost:8000/ti/check')
    TI_API_KEY = os.getenv('TI_API_KEY', 'dummy_key')
    
    # Log Paths
    LOG_DIRS = {
        'windows': os.getenv('WINDOWS_LOG_DIR', 'datasets/windows_logs/'),
        'linux': os.getenv('LINUX_LOG_DIR', 'datasets/linux_logs/'),
        'firewall': os.getenv('FIREWALL_LOG_DIR', 'datasets/firewall_logs/'),
        'generic': os.getenv('GENERIC_LOG_DIR', 'datasets/generic_logs/')
    }
    
    # Severity Thresholds
    SEVERITY_THRESHOLDS = {
        'critical': 0.9,
        'high': 0.7,
        'medium': 0.5,
        'low': 0.0
    }
    
    # Feature Extraction
    TIME_WINDOW_MINUTES = 60
    MAX_FEATURES = 50

