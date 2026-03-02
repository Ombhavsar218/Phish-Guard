"""
Threat Intelligence Integration
Enriches investigations with external threat data
"""

import requests
import hashlib
from .models import ThreatIntelConfig, IOC


class ThreatIntelService:
    """
    Service for querying threat intelligence sources
    """
    
    def __init__(self):
        self.configs = self._load_configs()
    
    def _load_configs(self):
        """Load enabled threat intel configurations"""
        configs = {}
        for config in ThreatIntelConfig.objects.filter(is_enabled=True):
            if config.api_key:
                configs[config.service_name] = {
                    'api_key': config.api_key,
                    'endpoint': config.endpoint_url
                }
        return configs
    
    def enrich_investigation(self, investigation):
        """
        Enrich investigation with threat intelligence
        """
        results = {
            'urls_checked': 0,
            'ips_checked': 0,
            'malicious_found': 0,
            'details': []
        }
        
        # Check URLs
        urls = investigation.iocs.filter(ioc_type='url')
        for url_ioc in urls:
            url_result = self.check_url(url_ioc.value)
            if url_result:
                results['urls_checked'] += 1
                if url_result.get('malicious'):
                    results['malicious_found'] += 1
                results['details'].append(url_result)
        
        # Check IPs
        ips = investigation.iocs.filter(ioc_type='ip')
        for ip_ioc in ips:
            ip_result = self.check_ip(ip_ioc.value)
            if ip_result:
                results['ips_checked'] += 1
                if ip_result.get('malicious'):
                    results['malicious_found'] += 1
                results['details'].append(ip_result)
        
        return results
    
    def check_url(self, url):
        """
        Check URL against threat intelligence sources
        """
        result = {
            'type': 'url',
            'value': url,
            'malicious': False,
            'sources': []
        }
        
        # VirusTotal URL check (simulated)
        if 'VirusTotal' in self.configs:
            vt_result = self._check_virustotal_url(url)
            if vt_result:
                result['sources'].append(vt_result)
                if vt_result.get('detections', 0) > 0:
                    result['malicious'] = True
        
        # URLScan.io check (simulated)
        if 'URLScan.io' in self.configs:
            urlscan_result = self._check_urlscan(url)
            if urlscan_result:
                result['sources'].append(urlscan_result)
        
        return result if result['sources'] else None
    
    def check_ip(self, ip):
        """
        Check IP against threat intelligence sources
        """
        result = {
            'type': 'ip',
            'value': ip,
            'malicious': False,
            'sources': []
        }
        
        # AbuseIPDB check (simulated)
        if 'AbuseIPDB' in self.configs:
            abuse_result = self._check_abuseipdb(ip)
            if abuse_result:
                result['sources'].append(abuse_result)
                if abuse_result.get('abuse_score', 0) > 50:
                    result['malicious'] = True
        
        return result if result['sources'] else None
    
    def _check_virustotal_url(self, url):
        """
        Check URL with VirusTotal (simulated for demo)
        In production, this would make actual API calls
        """
        # Simulate detection for suspicious TLDs
        suspicious_tlds = ['.tk', '.ml', '.ga', '.cf', '.gq']
        detections = 0
        
        for tld in suspicious_tlds:
            if tld in url.lower():
                detections = 5  # Simulate 5 vendors detecting it
                break
        
        return {
            'source': 'VirusTotal',
            'detections': detections,
            'total_scans': 70,
            'status': 'malicious' if detections > 0 else 'clean'
        }
    
    def _check_urlscan(self, url):
        """
        Check URL with URLScan.io (simulated)
        """
        return {
            'source': 'URLScan.io',
            'verdict': 'suspicious' if any(tld in url.lower() for tld in ['.tk', '.ml']) else 'clean',
            'screenshot_available': True
        }
    
    def _check_abuseipdb(self, ip):
        """
        Check IP with AbuseIPDB (simulated)
        """
        # Simulate abuse score for certain IP ranges
        abuse_score = 0
        
        # Simulate high abuse score for certain ranges
        if ip.startswith('185.') or ip.startswith('194.'):
            abuse_score = 75
        
        return {
            'source': 'AbuseIPDB',
            'abuse_score': abuse_score,
            'reports': abuse_score // 10,
            'status': 'malicious' if abuse_score > 50 else 'clean'
        }


def enrich_investigation_with_threat_intel(investigation):
    """
    Convenience function to enrich an investigation
    """
    service = ThreatIntelService()
    return service.enrich_investigation(investigation)
