from django.core.management.base import BaseCommand
from analyzer.models import RiskEngineConfig, DetectionRule, ThreatIntelConfig

class Command(BaseCommand):
    help = 'Initialize default admin configuration data'

    def handle(self, *args, **kwargs):
        # Risk Engine Configs
        risk_configs = [
            ('spf_failure_weight', 25.0, 'Weight added when SPF check fails'),
            ('dmarc_failure_weight', 20.0, 'Weight added when DMARC check fails'),
            ('dkim_failure_weight', 15.0, 'Weight added when DKIM check fails'),
            ('suspicious_tld_weight', 30.0, 'Weight for suspicious TLDs (.tk, .ml, etc)'),
            ('virustotal_threshold', 3.0, 'Minimum detections to flag as malicious'),
            ('ml_confidence_threshold', 0.75, 'ML model confidence threshold'),
        ]
        
        for name, value, desc in risk_configs:
            RiskEngineConfig.objects.get_or_create(
                name=name,
                defaults={'value': value, 'description': desc}
            )
        self.stdout.write(self.style.SUCCESS('✓ Risk engine configs initialized'))
        
        # Detection Rules
        rules = [
            ('Urgent Action Required', 'Detects urgent language commonly used in phishing', 'urgent|immediately|action required', 'high', 25),
            ('Verify Account', 'Detects account verification requests', 'verify your account|confirm your identity', 'high', 25),
            ('Suspicious Links', 'Detects suspicious URL patterns', 'bit\\.ly|tinyurl|suspicious', 'medium', 15),
            ('Password Reset', 'Detects password reset phishing attempts', 'reset.*password|change.*password', 'medium', 20),
            ('Prize/Lottery Scam', 'Detects lottery and prize scams', 'won|prize|lottery|claim', 'high', 30),
        ]
        
        for name, desc, pattern, severity, weight in rules:
            DetectionRule.objects.get_or_create(
                name=name,
                defaults={
                    'description': desc,
                    'pattern': pattern,
                    'severity': severity,
                    'score_weight': weight,
                    'is_enabled': True
                }
            )
        self.stdout.write(self.style.SUCCESS('✓ Detection rules initialized'))
        
        # Threat Intel Services
        services = [
            ('VirusTotal', 'https://www.virustotal.com/api/v3/', 'Malware and URL scanning'),
            ('AbuseIPDB', 'https://api.abuseipdb.com/api/v2/', 'IP reputation checking'),
            ('URLScan.io', 'https://urlscan.io/api/v1/', 'URL analysis and screenshots'),
        ]
        
        for service, endpoint, desc in services:
            ThreatIntelConfig.objects.get_or_create(
                service_name=service,
                defaults={'endpoint_url': endpoint, 'description': desc}
            )
        self.stdout.write(self.style.SUCCESS('✓ Threat intel services initialized'))
        
        self.stdout.write(self.style.SUCCESS('\n✅ All admin data initialized successfully!'))
