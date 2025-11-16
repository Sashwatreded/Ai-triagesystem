"""Log parsing and preprocessing module."""
import re
import json
import pandas as pd
from datetime import datetime
from typing import Dict, List, Optional, Any
from backend.utils.logger import setup_logger

logger = setup_logger(__name__)

class LogParser:
    """Parse and normalize various log formats."""
    
    def __init__(self):
        self.windows_patterns = {
            'event_id': r'EventID="?(\d+)"?',
            'time': r'TimeGenerated="([^"]+)"',
            'source': r'Source="([^"]+)"',
            'message': r'Message="([^"]*)"',
            'user': r'User="([^"]*)"',
            'computer': r'Computer="([^"]+)"',
        }
        
        self.linux_patterns = {
            'timestamp': r'(\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})',
            'hostname': r'(\S+)\s+',
            'process': r'(\S+):',
            'message': r':\s+(.+)',
        }
        
    def parse_windows_log(self, log_line: str) -> Optional[Dict[str, Any]]:
        """Parse Windows Event Log format."""
        try:
            parsed = {}
            for key, pattern in self.windows_patterns.items():
                match = re.search(pattern, log_line, re.IGNORECASE)
                if match:
                    parsed[key] = match.group(1)
            
            if parsed.get('event_id'):
                parsed['log_type'] = 'windows'
                parsed['raw'] = log_line
                return parsed
        except Exception as e:
            logger.error(f"Error parsing Windows log: {e}")
        return None
    
    def parse_linux_log(self, log_line: str) -> Optional[Dict[str, Any]]:
        """Parse Linux syslog format."""
        try:
            parsed = {}
            for key, pattern in self.linux_patterns.items():
                match = re.search(pattern, log_line)
                if match:
                    parsed[key] = match.group(1)
            
            if parsed.get('timestamp'):
                parsed['log_type'] = 'linux'
                parsed['raw'] = log_line
                return parsed
        except Exception as e:
            logger.error(f"Error parsing Linux log: {e}")
        return None
    
    def parse_firewall_log(self, log_line: str) -> Optional[Dict[str, Any]]:
        """Parse firewall log format."""
        try:
            # Common firewall log format: timestamp,action,src_ip,dst_ip,port,protocol
            parts = log_line.split(',')
            if len(parts) >= 6:
                return {
                    'log_type': 'firewall',
                    'timestamp': parts[0],
                    'action': parts[1],
                    'src_ip': parts[2],
                    'dst_ip': parts[3],
                    'port': parts[4],
                    'protocol': parts[5],
                    'raw': log_line
                }
        except Exception as e:
            logger.error(f"Error parsing firewall log: {e}")
        return None
    
    def parse_json_log(self, log_line: str) -> Optional[Dict[str, Any]]:
        """Parse JSON formatted logs."""
        try:
            data = json.loads(log_line)
            data['log_type'] = data.get('log_type', 'generic')
            data['raw'] = log_line
            return data
        except json.JSONDecodeError:
            return None
    
    def parse_log(self, log_line: str, log_format: str = 'auto') -> Optional[Dict[str, Any]]:
        """Parse log line using appropriate parser."""
        log_line = log_line.strip()
        if not log_line:
            return None
        
        # Try JSON first
        if log_line.startswith('{'):
            parsed = self.parse_json_log(log_line)
            if parsed:
                return parsed
        
        # Format-specific parsing
        if log_format == 'windows' or (log_format == 'auto' and 'EventID' in log_line):
            return self.parse_windows_log(log_line)
        elif log_format == 'linux' or (log_format == 'auto' and any(x in log_line for x in ['syslog', 'kernel', 'auth'])):
            return self.parse_linux_log(log_line)
        elif log_format == 'firewall' or (log_format == 'auto' and 'firewall' in log_line.lower()):
            return self.parse_firewall_log(log_line)
        
        # Fallback: generic parsing
        return {
            'log_type': 'generic',
            'raw': log_line,
            'timestamp': datetime.now().isoformat()
        }
    
    def normalize_logs(self, logs: List[Dict[str, Any]]) -> pd.DataFrame:
        """Normalize parsed logs into a DataFrame."""
        if not logs:
            return pd.DataFrame()
        
        df = pd.DataFrame(logs)
        
        # Standardize timestamp
        if 'timestamp' in df.columns:
            df['timestamp'] = pd.to_datetime(df['timestamp'], errors='coerce')
        elif 'time' in df.columns:
            df['timestamp'] = pd.to_datetime(df['time'], errors='coerce')
        elif 'TimeGenerated' in df.columns:
            df['timestamp'] = pd.to_datetime(df['TimeGenerated'], errors='coerce')
        else:
            df['timestamp'] = pd.Timestamp.now()
        
        # Fill missing values
        df = df.fillna('')
        
        return df

