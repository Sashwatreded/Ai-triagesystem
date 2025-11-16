"""Feature extraction module for security logs."""
import pandas as pd
import numpy as np
from datetime import datetime, timedelta
from typing import Dict, List, Any
from collections import Counter
import ipaddress
import re
from backend.utils.logger import setup_logger

logger = setup_logger(__name__)

class FeatureExtractor:
    """Extract features from security logs for ML models."""
    
    def __init__(self, time_window_minutes: int = 60):
        self.time_window_minutes = time_window_minutes
        
    def is_valid_ip(self, ip_str: str) -> bool:
        """Check if string is a valid IP address."""
        try:
            ipaddress.ip_address(str(ip_str))
            return True
        except (ValueError, AttributeError):
            return False
    
    def is_private_ip(self, ip_str: str) -> bool:
        """Check if IP is private."""
        try:
            ip = ipaddress.ip_address(str(ip_str))
            return ip.is_private
        except (ValueError, AttributeError):
            return False
    
    def extract_basic_features(self, df: pd.DataFrame) -> pd.DataFrame:
        """Extract basic features from log DataFrame."""
        features = pd.DataFrame()
        
        # Time-based features
        if 'timestamp' in df.columns:
            features['hour'] = pd.to_datetime(df['timestamp']).dt.hour
            features['day_of_week'] = pd.to_datetime(df['timestamp']).dt.dayofweek
            features['is_weekend'] = features['day_of_week'].isin([5, 6]).astype(int)
        
        # Event type features
        if 'event_id' in df.columns:
            features['event_id'] = df['event_id'].astype(str)
        if 'action' in df.columns:
            features['action_type'] = df['action'].astype(str)
        
        # IP address features
        for ip_col in ['src_ip', 'dst_ip', 'ip']:
            if ip_col in df.columns:
                features[f'{ip_col}_is_valid'] = df[ip_col].apply(self.is_valid_ip).astype(int)
                features[f'{ip_col}_is_private'] = df[ip_col].apply(self.is_private_ip).astype(int)
        
        # Port features
        if 'port' in df.columns:
            features['port'] = pd.to_numeric(df['port'], errors='coerce').fillna(0)
            features['is_privileged_port'] = (features['port'] < 1024).astype(int)
            features['is_common_port'] = features['port'].isin([22, 23, 25, 53, 80, 443, 3306, 5432, 8080]).astype(int)
        
        # Protocol features
        if 'protocol' in df.columns:
            features['protocol'] = df['protocol'].astype(str)
        
        # User features
        if 'user' in df.columns or 'User' in df.columns:
            user_col = 'user' if 'user' in df.columns else 'User'
            features['user_present'] = (df[user_col] != '').astype(int)
        
        # Message length
        if 'message' in df.columns or 'Message' in df.columns:
            msg_col = 'message' if 'message' in df.columns else 'Message'
            features['message_length'] = df[msg_col].astype(str).str.len()
            features['message_word_count'] = df[msg_col].astype(str).str.split().str.len()
        
        return features
    
    def extract_statistical_features(self, df: pd.DataFrame, time_window: timedelta = None) -> pd.DataFrame:
        """Extract statistical features based on time windows."""
        if time_window is None:
            time_window = timedelta(minutes=self.time_window_minutes)
        
        features = pd.DataFrame(index=df.index)
        
        if 'timestamp' not in df.columns:
            return features
        
        df['timestamp'] = pd.to_datetime(df['timestamp'])
        
        # Count events in time window
        features['events_in_window'] = df['timestamp'].apply(
            lambda x: len(df[(df['timestamp'] >= x - time_window) & (df['timestamp'] <= x)])
        )
        
        # Unique source IPs in window
        if 'src_ip' in df.columns:
            features['unique_src_ips_in_window'] = df['timestamp'].apply(
                lambda x: df.loc[
                    (df['timestamp'] >= x - time_window) & (df['timestamp'] <= x),
                    'src_ip'
                ].nunique()
            )
        
        # Unique destination IPs in window
        if 'dst_ip' in df.columns:
            features['unique_dst_ips_in_window'] = df['timestamp'].apply(
                lambda x: df.loc[
                    (df['timestamp'] >= x - time_window) & (df['timestamp'] <= x),
                    'dst_ip'
                ].nunique()
            )
        
        # Failed login attempts
        if 'event_id' in df.columns:
            failed_login_ids = ['4625', '4740', '4776']  # Windows failed login events
            features['failed_logins_in_window'] = df['timestamp'].apply(
                lambda x: len(df[
                    (df['timestamp'] >= x - time_window) & 
                    (df['timestamp'] <= x) & 
                    (df['event_id'].astype(str).isin(failed_login_ids))
                ])
            )
        
        return features
    
    def extract_text_features(self, df: pd.DataFrame) -> pd.DataFrame:
        """Extract text-based features from log messages."""
        features = pd.DataFrame(index=df.index)
        
        # Get message column
        msg_col = None
        for col in ['message', 'Message', 'raw']:
            if col in df.columns:
                msg_col = col
                break
        
        if msg_col is None:
            return features
        
        messages = df[msg_col].astype(str).str.lower()
        
        # Threat keywords
        threat_keywords = [
            'failed', 'denied', 'blocked', 'unauthorized', 'attack',
            'malware', 'virus', 'exploit', 'intrusion', 'breach',
            'suspicious', 'anomaly', 'brute', 'force', 'scan'
        ]
        
        for keyword in threat_keywords:
            features[f'contains_{keyword}'] = messages.str.contains(keyword, regex=False).astype(int)
        
        # Suspicious patterns
        features['has_ip_in_message'] = messages.str.contains(r'\d+\.\d+\.\d+\.\d+').astype(int)
        features['has_url'] = messages.str.contains(r'http[s]?://').astype(int)
        features['has_email'] = messages.str.contains(r'[\w\.-]+@[\w\.-]+\.\w+').astype(int)
        
        return features
    
    def extract_all_features(self, df: pd.DataFrame) -> pd.DataFrame:
        """Extract all features from log DataFrame."""
        if df.empty:
            return pd.DataFrame()
        
        logger.info(f"Extracting features from {len(df)} logs")
        
        # Combine all feature sets
        basic_features = self.extract_basic_features(df)
        statistical_features = self.extract_statistical_features(df)
        text_features = self.extract_text_features(df)
        
        # Merge all features (handle empty dataframes)
        all_features_list = []
        if not basic_features.empty:
            all_features_list.append(basic_features)
        if not statistical_features.empty:
            all_features_list.append(statistical_features)
        if not text_features.empty:
            all_features_list.append(text_features)
        
        if not all_features_list:
            return pd.DataFrame(index=df.index)
        
        all_features = pd.concat(all_features_list, axis=1)
        
        # One-hot encode categorical features
        categorical_cols = all_features.select_dtypes(include=['object']).columns
        for col in categorical_cols:
            if all_features[col].nunique() < 20:  # Only encode if reasonable number of categories
                dummies = pd.get_dummies(all_features[col], prefix=col, drop_first=True)
                all_features = pd.concat([all_features.drop(columns=[col]), dummies], axis=1)
            else:
                all_features = all_features.drop(columns=[col])
        
        # Fill NaN values
        all_features = all_features.fillna(0)
        
        # Select top features if too many
        if len(all_features.columns) > 50:
            # Keep most important features
            variance = all_features.var()
            top_features = variance.nlargest(50).index
            all_features = all_features[top_features]
        
        logger.info(f"Extracted {len(all_features.columns)} features")
        
        return all_features
