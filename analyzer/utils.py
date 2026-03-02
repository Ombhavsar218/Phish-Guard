import re
from .models import IOC

def extract_iocs_from_text(text, investigation):
    """
    Extract IOCs (IPs, domains, URLs, emails) from text content
    """
    if not text:
        return
    
    # IP Address pattern
    ip_pattern = r'\b(?:\d{1,3}\.){3}\d{1,3}\b'
    ips = re.findall(ip_pattern, text)
    for ip in set(ips):
        # Basic validation
        parts = ip.split('.')
        if all(0 <= int(part) <= 255 for part in parts):
            IOC.objects.get_or_create(
                investigation=investigation,
                ioc_type='ip',
                value=ip,
                defaults={'description': 'Automatically extracted from email content'}
            )
    
    # Email pattern
    email_pattern = r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b'
    emails = re.findall(email_pattern, text)
    for email in set(emails):
        IOC.objects.get_or_create(
            investigation=investigation,
            ioc_type='email',
            value=email.lower(),
            defaults={'description': 'Automatically extracted from email content'}
        )
    
    # URL pattern
    url_pattern = r'https?://[^\s<>"{}|\\^`\[\]]+'
    urls = re.findall(url_pattern, text)
    for url in set(urls):
        IOC.objects.get_or_create(
            investigation=investigation,
            ioc_type='url',
            value=url,
            defaults={'description': 'Automatically extracted from email content'}
        )
    
    # Domain pattern (excluding emails)
    domain_pattern = r'\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}\b'
    domains = re.findall(domain_pattern, text.lower())
    for domain in set(domains):
        # Skip if it's part of an email
        if not any(domain in email for email in emails):
            IOC.objects.get_or_create(
                investigation=investigation,
                ioc_type='domain',
                value=domain,
                defaults={'description': 'Automatically extracted from email content'}
            )


def extract_email_domains(investigation):
    """
    Extract domains from email addresses in headers and body
    """
    domains_to_check = []
    
    # Extract from sender email
    if investigation.sender_email and '@' in investigation.sender_email:
        domain = investigation.sender_email.split('@')[-1].lower()
        domains_to_check.append(('sender', domain))
    
    # Extract from all email IOCs
    email_iocs = investigation.iocs.filter(ioc_type='email')
    for email_ioc in email_iocs:
        if '@' in email_ioc.value:
            domain = email_ioc.value.split('@')[-1].lower()
            domains_to_check.append(('email_body', domain))
    
    # Create domain IOCs
    for source, domain in domains_to_check:
        IOC.objects.get_or_create(
            investigation=investigation,
            ioc_type='domain',
            value=domain,
            defaults={'description': f'Domain extracted from {source}'}
        )
    
    return len(domains_to_check)


def extract_header_ips(parsed_data, investigation):
    """
    Extract IPs from email headers (Received chain, X-Originating-IP)
    """
    ips_found = []
    
    # Extract from X-Originating-IP
    if parsed_data and 'headers' in parsed_data:
        x_orig_ip = parsed_data['headers'].get('x_originating_ip', '')
        if x_orig_ip:
            ips_found.append(('X-Originating-IP', x_orig_ip))
        
        # Extract from Received headers
        received_headers = parsed_data['headers'].get('received', [])
        if isinstance(received_headers, list):
            for received in received_headers:
                # Extract IPs from Received header
                ip_pattern = r'\[?(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\]?'
                ips = re.findall(ip_pattern, str(received))
                for ip in ips:
                    # Validate IP
                    parts = ip.split('.')
                    if all(0 <= int(part) <= 255 for part in parts):
                        ips_found.append(('Received-Header', ip))
    
    # Create IP IOCs
    unique_ips = set()
    for source, ip in ips_found:
        if ip not in unique_ips:
            unique_ips.add(ip)
            IOC.objects.get_or_create(
                investigation=investigation,
                ioc_type='ip',
                value=ip,
                defaults={'description': f'Extracted from {source}'}
            )
    
    return len(unique_ips)


def extract_domains_from_body_emails(text, investigation):
    """
    Extract domains from email addresses found in body text
    """
    if not text:
        return 0
    
    # Find all email addresses
    email_pattern = r'\b[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[A-Z|a-z]{2,})\b'
    domains = re.findall(email_pattern, text)
    
    count = 0
    for domain in set(domains):
        IOC.objects.get_or_create(
            investigation=investigation,
            ioc_type='domain',
            value=domain.lower(),
            defaults={'description': 'Domain extracted from email address in body'}
        )
        count += 1
    
    return count


def calculate_risk_score(investigation):
    """
    Calculate risk score based on various factors
    Returns: (score, risk_level, breakdown)
    """
    from .models import DetectionRule, RiskEngineConfig, TriggeredRule
    
    score = 0
    breakdown = {
        'rules_triggered': [],
        'auth_failures': [],
        'suspicious_indicators': [],
        'total_score': 0
    }
    
    email_content = investigation.email_content.lower() if investigation.email_content else ''
    
    # Check detection rules
    rules = DetectionRule.objects.filter(is_enabled=True)
    for rule in rules:
        pattern = rule.pattern.lower()
        if re.search(pattern, email_content):
            score += rule.score_weight
            
            # Track triggered rule
            TriggeredRule.objects.create(
                investigation=investigation,
                rule=rule,
                score_contribution=rule.score_weight,
                matched_content=f"Pattern '{rule.pattern}' matched in email content"
            )
            
            # Update rule trigger count
            rule.trigger_count += 1
            rule.save()
            
            breakdown['rules_triggered'].append({
                'name': rule.name,
                'severity': rule.get_severity_display(),
                'score': rule.score_weight,
                'description': rule.description
            })
    
    # Check authentication results
    configs = {config.name: config.value for config in RiskEngineConfig.objects.all()}
    
    if investigation.spf_result and 'fail' in investigation.spf_result.lower():
        spf_weight = int(configs.get('spf_failure_weight', 25))
        score += spf_weight
        breakdown['auth_failures'].append({
            'type': 'SPF',
            'result': 'FAIL',
            'score': spf_weight,
            'description': 'Sender Policy Framework check failed'
        })
    
    if investigation.dmarc_result and 'fail' in investigation.dmarc_result.lower():
        dmarc_weight = int(configs.get('dmarc_failure_weight', 20))
        score += dmarc_weight
        breakdown['auth_failures'].append({
            'type': 'DMARC',
            'result': 'FAIL',
            'score': dmarc_weight,
            'description': 'Domain-based Message Authentication failed'
        })
    
    if investigation.dkim_result and 'fail' in investigation.dkim_result.lower():
        dkim_weight = int(configs.get('dkim_failure_weight', 15))
        score += dkim_weight
        breakdown['auth_failures'].append({
            'type': 'DKIM',
            'result': 'FAIL',
            'score': dkim_weight,
            'description': 'DomainKeys Identified Mail check failed'
        })
    
    # Check for suspicious TLDs
    suspicious_tlds = ['.tk', '.ml', '.ga', '.cf', '.gq', '.xyz', '.top', '.club']
    if investigation.suspicious_url:
        for tld in suspicious_tlds:
            if tld in investigation.suspicious_url.lower():
                tld_weight = int(configs.get('suspicious_tld_weight', 30))
                score += tld_weight
                breakdown['suspicious_indicators'].append({
                    'type': 'Suspicious TLD',
                    'value': tld,
                    'score': tld_weight,
                    'description': f'URL contains suspicious top-level domain {tld}'
                })
                break
    
    # Check for suspicious sender domain
    if investigation.sender_email:
        sender_domain = investigation.sender_email.split('@')[-1] if '@' in investigation.sender_email else ''
        for tld in suspicious_tlds:
            if tld in sender_domain.lower():
                score += 20
                breakdown['suspicious_indicators'].append({
                    'type': 'Suspicious Sender Domain',
                    'value': sender_domain,
                    'score': 20,
                    'description': f'Sender domain uses suspicious TLD'
                })
                break
    
    # Determine risk level
    if score >= 70:
        risk_level = 'critical'
    elif score >= 50:
        risk_level = 'high'
    elif score >= 30:
        risk_level = 'medium'
    else:
        risk_level = 'low'
    
    breakdown['total_score'] = min(score, 100)
    
    return min(score, 100), risk_level, breakdown
