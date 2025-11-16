"""Threat Intelligence integration module."""
import requests
from typing import Dict, List, Optional, Any
from backend.config import Config
from backend.utils.logger import setup_logger

logger = setup_logger(__name__)

class ThreatIntelligence:
    """Interface for threat intelligence feeds."""
    
    def __init__(self):
        self.api_url = Config.TI_API_URL
        self.api_key = Config.TI_API_KEY
        # Local threat intelligence database (for demo)
        self.local_ti_db = {
            'known_malicious_ips': set([
                '192.168.1.100', '10.0.0.50', '172.16.0.10'
            ]),
            'known_malicious_domains': set([
                'malicious-site.com', 'evil-domain.net'
            ]),
            'known_cve_ids': set([
                'CVE-2023-1234', 'CVE-2023-5678'
            ])
        }
    
    def check_ip(self, ip_address: str) -> Dict[str, Any]:
        """Check IP address against threat intelligence."""
        result = {
            'ip': ip_address,
            'is_malicious': False,
            'threat_types': [],
            'confidence': 0.0,
            'sources': []
        }
        
        # Check local database
        if ip_address in self.local_ti_db['known_malicious_ips']:
            result['is_malicious'] = True
            result['threat_types'].append('Known Malicious IP')
            result['confidence'] = 0.9
            result['sources'].append('Local TI Database')
            return result
        
        # Check external API (if configured)
        try:
            response = self._query_external_ti(ip_address)
            if response:
                result.update(response)
        except Exception as e:
            logger.warning(f"Error querying external TI: {e}")
            # Return basic result for demo
            result['sources'].append('TI API (Unavailable)')
        
        return result
    
    def check_domain(self, domain: str) -> Dict[str, Any]:
        """Check domain against threat intelligence."""
        result = {
            'domain': domain,
            'is_malicious': False,
            'threat_types': [],
            'confidence': 0.0,
            'sources': []
        }
        
        # Check local database
        if domain.lower() in [d.lower() for d in self.local_ti_db['known_malicious_domains']]:
            result['is_malicious'] = True
            result['threat_types'].append('Known Malicious Domain')
            result['confidence'] = 0.9
            result['sources'].append('Local TI Database')
        
        return result
    
    def check_hash(self, file_hash: str) -> Dict[str, Any]:
        """Check file hash against threat intelligence."""
        result = {
            'hash': file_hash,
            'is_malicious': False,
            'threat_types': [],
            'confidence': 0.0,
            'sources': []
        }
        
        # Placeholder for hash checking
        return result
    
    def _query_external_ti(self, indicator: str, indicator_type: str = 'ip') -> Optional[Dict[str, Any]]:
        """Query external threat intelligence API."""
        try:
            headers = {
                'Authorization': f'Bearer {self.api_key}',
                'Content-Type': 'application/json'
            }
            
            payload = {
                'indicator': indicator,
                'type': indicator_type
            }
            
            # For demo, return None (would make actual API call)
            # response = requests.post(self.api_url, json=payload, headers=headers, timeout=5)
            # return response.json() if response.status_code == 200 else None
            
            return None
        except Exception as e:
            logger.error(f"Error querying external TI: {e}")
            return None
    
    def enrich_alert(self, alert: Dict[str, Any]) -> Dict[str, Any]:
        """Enrich alert with threat intelligence data."""
        enriched = alert.copy()
        enriched['ti_data'] = {}
        
        # Check source IP
        if 'src_ip' in alert and alert['src_ip']:
            ti_result = self.check_ip(alert['src_ip'])
            enriched['ti_data']['src_ip'] = ti_result
            if ti_result['is_malicious']:
                enriched['threat_score'] = min(1.0, enriched.get('threat_score', 0.5) + 0.3)
        
        # Check destination IP
        if 'dst_ip' in alert and alert['dst_ip']:
            ti_result = self.check_ip(alert['dst_ip'])
            enriched['ti_data']['dst_ip'] = ti_result
        
        # Check domain
        if 'domain' in alert and alert['domain']:
            ti_result = self.check_domain(alert['domain'])
            enriched['ti_data']['domain'] = ti_result
        
        return enriched

