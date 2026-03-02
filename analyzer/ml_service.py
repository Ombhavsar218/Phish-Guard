"""
ML Service for Phishing Detection
Provides ML-based predictions with transparency
"""

import re
from .models import RiskEngineConfig


class MLPhishingDetector:
    """
    ML-based phishing detector with explainable features
    """
    
    VERSION = "1.0.0"
    
    def __init__(self):
        self.features = {}
        self.confidence = 0.0
        self.prediction = "unknown"
        self.feature_weights = self._load_feature_weights()
    
    def _load_feature_weights(self):
        """Load ML feature weights - Aggressive phishing detection"""
        return {
            'triggered_detection_rules': 0.40,  # HIGHEST - Actual triggered rules (40%)
            'urgent_action': 0.08,              # Urgent Action Required rule
            'verify_account': 0.08,             # Verify Account rule
            'password_reset': 0.06,             # Password Reset rule
            'lottery_scam': 0.12,               # Prize/Lottery Scam rule
            'suspicious_links': 0.05,           # Suspicious Links rule
            'suspicious_tld': 0.06,             # Suspicious TLD detection
            'authentication_failures': 0.02,    # SPF/DKIM/DMARC failures
            'brand_impersonation': 0.10,        # Brand impersonation
            'financial_theft': 0.01,            # Financial/credential theft
            'threat_language': 0.01,            # Threat/suspension language
            'url_count': 0.005,                 # URL count analysis
            'auth_content_mismatch': 0.005      # Auth pass but suspicious content
        }
    
    def predict(self, investigation):
        """
        Predict if email is phishing with confidence score
        Returns: (prediction, confidence, features)
        """
        self.features = self._extract_features(investigation)
        self.confidence = self._calculate_confidence()
        self.prediction = self._make_prediction()
        
        return {
            'prediction': self.prediction,
            'confidence': round(self.confidence * 100, 2),
            'features': self.features,
            'model_version': self.VERSION
        }
    
    def _extract_features(self, investigation):
        """Extract ML features from investigation - Enhanced with all detection rules"""
        from .models import TriggeredRule
        
        features = {}
        
        # Get email content and strip HTML tags for better pattern matching
        email_content = investigation.email_content or ''
        
        # Strip HTML tags
        import re
        email_content_clean = re.sub(r'<[^>]+>', ' ', email_content)  # Remove HTML tags
        email_content_clean = re.sub(r'\s+', ' ', email_content_clean)  # Normalize whitespace
        email_content_clean = email_content_clean.lower().strip()
        
        # CRITICAL: Check triggered detection rules first
        triggered_rules = TriggeredRule.objects.filter(investigation=investigation)
        rule_score = 0.0
        high_severity_count = 0
        medium_severity_count = 0
        
        for triggered in triggered_rules:
            if triggered.rule.severity == 'high':
                high_severity_count += 1
                rule_score += 0.15  # Each high severity rule adds 15%
            elif triggered.rule.severity == 'medium':
                medium_severity_count += 1
                rule_score += 0.08  # Each medium severity rule adds 8%
        
        # Cap rule score at 1.0
        rule_score = min(rule_score, 1.0)
        
        features['triggered_detection_rules'] = {
            'value': f'{high_severity_count} High, {medium_severity_count} Medium',
            'score': rule_score,
            'description': f'{high_severity_count} high-severity and {medium_severity_count} medium-severity rules triggered'
        }
        
        # Feature 1: Urgent Action Required (Detection Rule)
        urgent_patterns = ['urgent', 'immediately', 'action required', 'act now', 'hurry', 'deadline', 'expires', 'expire']
        urgent_count = sum(1 for pattern in urgent_patterns if pattern in email_content_clean)
        
        # Urgency is a strong phishing indicator
        urgent_score = 0.0
        if urgent_count >= 3:
            urgent_score = 1.0
        elif urgent_count >= 2:
            urgent_score = 0.7
        elif urgent_count >= 1:
            urgent_score = 0.4
        
        features['urgent_action'] = {
            'value': urgent_count,
            'score': urgent_score,
            'description': f'Found {urgent_count} urgent action indicators'
        }
        
        # Feature 2: Account Verification Requests (Detection Rule)
        verify_patterns = ['verify your account', 'confirm your identity', 'verify', 'confirm', 'validate', 'authenticate']
        verify_count = sum(1 for pattern in verify_patterns if pattern in email_content_clean)
        features['verify_account'] = {
            'value': verify_count,
            'score': min(verify_count / 1.5, 1.0),  # More sensitive
            'description': f'Found {verify_count} verification request indicators'
        }
        
        # Feature 3: Password Reset Phishing (Detection Rule)
        password_patterns = ['reset.*password', 'change.*password', 'update.*password', 'password', 'credentials']
        password_count = sum(1 for pattern in password_patterns if re.search(pattern, email_content_clean))
        features['password_reset'] = {
            'value': password_count,
            'score': min(password_count / 1.5, 1.0),  # More sensitive
            'description': f'Found {password_count} password-related indicators'
        }
        
        # Feature 4: Prize/Lottery Scam (Detection Rule)
        lottery_patterns = ['won', 'winner', 'prize', 'lottery', 'claim', 'congratulations',
                           'million', 'pounds', 'dollars', 'inheritance', 'beneficiary', 'award',
                           'mega', 'international', 'notification']
        lottery_count = sum(1 for pattern in lottery_patterns if pattern in email_content_clean)
        
        # Lottery scams are VERY suspicious - even 1 match should score high
        lottery_score = 0.0
        if lottery_count >= 4:
            lottery_score = 1.0  # 4+ matches = definite scam
        elif lottery_count >= 2:
            lottery_score = 0.8  # 2-3 matches = very likely scam
        elif lottery_count >= 1:
            lottery_score = 0.5  # 1 match = suspicious
        
        features['lottery_scam'] = {
            'value': lottery_count,
            'score': lottery_score,
            'description': f'Found {lottery_count} lottery/prize scam indicators'
        }
        
        # Feature 5: Suspicious Links (Detection Rule)
        suspicious_link_patterns = ['bit.ly', 'tinyurl', 'goo.gl', 'ow.ly', 't.co']
        link_count = sum(1 for pattern in suspicious_link_patterns if pattern in email_content_clean)
        features['suspicious_links'] = {
            'value': link_count,
            'score': min(link_count / 1.0, 1.0),
            'description': f'Found {link_count} suspicious URL shorteners'
        }
        
        # Feature 6: Suspicious TLDs
        suspicious_tlds = ['.tk', '.ml', '.ga', '.cf', '.gq', '.xyz', '.top', '.club']
        tld_score = 0.0
        
        # Check in URLs
        url_iocs = investigation.iocs.filter(ioc_type='url')
        for url in url_iocs:
            if any(tld in url.value.lower() for tld in suspicious_tlds):
                tld_score = 1.0
                break
        
        # Check in sender domain
        if investigation.sender_email and tld_score == 0.0:
            sender_domain = investigation.sender_email.split('@')[-1].lower()
            if any(tld in sender_domain for tld in suspicious_tlds):
                tld_score = 0.8
        
        features['suspicious_tld'] = {
            'value': 'Detected' if tld_score > 0 else 'None',
            'score': tld_score,
            'description': 'Suspicious top-level domain detected'
        }
        
        # Feature 7: Authentication Failures (SPF, DKIM, DMARC)
        auth_failures = 0
        auth_details = []
        
        if investigation.spf_result and 'fail' in investigation.spf_result.lower():
            auth_failures += 1
            auth_details.append('SPF')
        if investigation.dkim_result and 'fail' in investigation.dkim_result.lower():
            auth_failures += 1
            auth_details.append('DKIM')
        if investigation.dmarc_result and 'fail' in investigation.dmarc_result.lower():
            auth_failures += 1
            auth_details.append('DMARC')
        
        features['authentication_failures'] = {
            'value': auth_failures,
            'score': auth_failures / 3.0,
            'description': f'{auth_failures}/3 authentication checks failed: {", ".join(auth_details) if auth_details else "None"}'
        }
        
        # Feature 8: Brand Impersonation / Domain Mismatch
        domain_mismatch_score = 0.0
        impersonation_detected = False
        
        if investigation.sender_email:
            sender_domain = investigation.sender_email.split('@')[-1].lower()
            
            # Check if Gmail/Yahoo/Outlook is impersonating brands
            if sender_domain in ['gmail.com', 'yahoo.com', 'outlook.com', 'hotmail.com']:
                brand_indicators = [
                    'paypal', 'amazon', 'microsoft', 'apple', 'bank', 'lottery', 
                    'mega international', 'ebay', 'netflix', 'facebook', 'google',
                    'irs', 'fedex', 'ups', 'dhl', 'wells fargo', 'chase', 'citibank',
                    'official', 'department', 'agency', 'government'
                ]
                
                # Check for brand impersonation
                for brand in brand_indicators:
                    if brand in email_content_clean:
                        domain_mismatch_score = 1.0  # Maximum score for impersonation
                        impersonation_detected = True
                        break
            
            # Also check if sender domain itself is suspicious (not from real brand)
            elif not sender_domain in ['gmail.com', 'yahoo.com', 'outlook.com', 'hotmail.com']:
                # Check if domain is trying to look like a brand
                brand_domains = ['paypal', 'amazon', 'microsoft', 'apple', 'bank', 'secure', 'verify', 'account']
                for brand in brand_domains:
                    if brand in sender_domain:
                        domain_mismatch_score = 1.0
                        impersonation_detected = True
                        break
        
        features['brand_impersonation'] = {
            'value': 'DETECTED' if impersonation_detected else 'None',
            'score': domain_mismatch_score,
            'description': 'Brand impersonation via legitimate email service' if impersonation_detected else 'No impersonation detected'
        }
        
        # Feature 9: Financial/Credential Theft Indicators
        financial_patterns = ['bank', 'credit card', 'social security', 'ssn', 'account number', 
                             'routing number', 'payment', 'billing', 'invoice', 'refund', 'balance', 'funds']
        financial_count = sum(1 for pattern in financial_patterns if pattern in email_content_clean)
        features['financial_theft'] = {
            'value': financial_count,
            'score': min(financial_count / 2.0, 1.0),  # More sensitive
            'description': f'Found {financial_count} financial/credential theft indicators'
        }
        
        # Feature 10: Threat/Suspension Language
        threat_patterns = ['suspend', 'suspended', 'locked', 'disabled', 'terminated', 
                          'blocked', 'restricted', 'unauthorized', 'violation', 'limited', 'frozen']
        threat_count = sum(1 for pattern in threat_patterns if pattern in email_content_clean)
        features['threat_language'] = {
            'value': threat_count,
            'score': min(threat_count / 1.5, 1.0),  # More sensitive
            'description': f'Found {threat_count} threat/suspension indicators'
        }
        
        # Feature 11: URL Count and Characteristics
        url_count = investigation.iocs.filter(ioc_type='url').count()
        url_score = 0.0
        
        if url_count > 5:
            url_score = 1.0
        elif url_count > 3:
            url_score = 0.7
        elif url_count > 1:
            url_score = 0.4
        
        features['url_count'] = {
            'value': url_count,
            'score': url_score,
            'description': f'{url_count} URLs found in email'
        }
        
        # Feature 12: Authentication Pass but Suspicious Content
        # This catches legitimate infrastructure abuse
        auth_pass_but_suspicious = 0.0
        auth_passes = (
            investigation.spf_result and 'pass' in investigation.spf_result.lower() and
            investigation.dkim_result and 'pass' in investigation.dkim_result.lower() and
            investigation.dmarc_result and 'pass' in investigation.dmarc_result.lower()
        )
        
        # If auth passes but we have high suspicious indicators
        suspicious_score = (
            lottery_count + urgent_count + verify_count + 
            password_count + financial_count + threat_count
        )
        
        if auth_passes and suspicious_score >= 3:
            auth_pass_but_suspicious = 0.8
        
        features['auth_content_mismatch'] = {
            'value': 'Detected' if auth_pass_but_suspicious > 0 else 'Normal',
            'score': auth_pass_but_suspicious,
            'description': 'Legitimate infrastructure used for suspicious content'
        }
        
        return features
    
    def _calculate_confidence(self):
        """Calculate ML confidence score"""
        weighted_sum = 0.0
        
        for feature_name, weight in self.feature_weights.items():
            if feature_name in self.features:
                feature_score = self.features[feature_name]['score']
                weighted_sum += feature_score * weight
        
        return weighted_sum
    
    def _make_prediction(self):
        """Make final prediction based on confidence"""
        # Use fixed thresholds for consistent classification
        # These align with the UI display
        
        if self.confidence >= 0.50:  # 50% or higher
            return 'phishing'
        elif self.confidence >= 0.30:  # 30-49%
            return 'suspicious'
        else:  # Below 30%
            return 'legitimate'


def get_ml_prediction(investigation):
    """
    Convenience function to get ML prediction
    """
    detector = MLPhishingDetector()
    return detector.predict(investigation)
