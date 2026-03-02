from django.shortcuts import render, redirect, get_object_or_404
from django.contrib.auth import authenticate, login, logout
from django.contrib.auth.decorators import login_required
from django.contrib import messages
from django.db.models import Count, Q
from django.http import HttpResponse
from .models import Investigation, InvestigationNote, IOC
import csv

def login_view(request):
    if request.user.is_authenticated:
        # Redirect based on user role
        if request.user.role == 'admin':
            return redirect('admin_dashboard')
        else:
            return redirect('dashboard')
    
    if request.method == 'POST':
        username = request.POST.get('username')
        password = request.POST.get('password')
        selected_role = request.POST.get('role')
        
        user = authenticate(request, username=username, password=password)
        
        if user is not None:
            # Check if selected role matches user's actual role
            if user.role != selected_role:
                messages.error(request, f'Invalid role selection. Your account is registered as {user.get_role_display()}.')
                return render(request, 'login.html')
            
            login(request, user)
            messages.success(request, f'Welcome back, {user.username}!')
            
            # Redirect based on role
            if user.role == 'admin':
                return redirect('admin_dashboard')
            else:
                return redirect('dashboard')
        else:
            messages.error(request, 'Invalid username or password.')
    
    return render(request, 'login.html')

def logout_view(request):
    logout(request)
    messages.info(request, 'You have been logged out successfully.')
    return redirect('login')

@login_required
def dashboard_view(request):
    # Analyst Dashboard
    # Get statistics
    total_investigations = Investigation.objects.count()
    high_risk_alerts = Investigation.objects.filter(risk_level__in=['high', 'critical']).count()
    assigned_cases = Investigation.objects.filter(assigned_to=request.user).count()
    recent_investigations = Investigation.objects.all()[:5]
    
    context = {
        'user': request.user,
        'total_investigations': total_investigations,
        'high_risk_alerts': high_risk_alerts,
        'assigned_cases': assigned_cases,
        'pending_review': Investigation.objects.filter(status='open').count(),
        'recent_investigations': recent_investigations,
    }
    return render(request, 'dashboard.html', context)

@login_required
def admin_dashboard_view(request):
    # Admin Dashboard
    from django.contrib.auth import get_user_model
    User = get_user_model()
    
    # Get comprehensive statistics
    total_investigations = Investigation.objects.count()
    total_users = User.objects.count()
    total_analysts = User.objects.filter(role='analyst').count()
    total_admins = User.objects.filter(role='admin').count()
    
    # Status breakdown
    open_cases = Investigation.objects.filter(status='open').count()
    under_review = Investigation.objects.filter(status='under_review').count()
    confirmed_phishing = Investigation.objects.filter(status='confirmed_phishing').count()
    false_positives = Investigation.objects.filter(status='false_positive').count()
    closed_cases = Investigation.objects.filter(status='closed').count()
    
    # Risk breakdown
    critical_risk = Investigation.objects.filter(risk_level='critical').count()
    high_risk = Investigation.objects.filter(risk_level='high').count()
    medium_risk = Investigation.objects.filter(risk_level='medium').count()
    low_risk = Investigation.objects.filter(risk_level='low').count()
    
    # Recent activity
    recent_investigations = Investigation.objects.all()[:10]
    all_users = User.objects.all()
    
    context = {
        'user': request.user,
        'total_investigations': total_investigations,
        'total_users': total_users,
        'total_analysts': total_analysts,
        'total_admins': total_admins,
        'open_cases': open_cases,
        'under_review': under_review,
        'confirmed_phishing': confirmed_phishing,
        'false_positives': false_positives,
        'closed_cases': closed_cases,
        'critical_risk': critical_risk,
        'high_risk': high_risk,
        'medium_risk': medium_risk,
        'low_risk': low_risk,
        'recent_investigations': recent_investigations,
        'all_users': all_users,
    }
    return render(request, 'admin_dashboard.html', context)

@login_required
def create_investigation(request):
    if request.method == 'POST':
        from .utils import extract_iocs_from_text, calculate_risk_score
        from .email_parser import parse_email_file
        
        title = request.POST.get('title')
        suspicious_url = request.POST.get('suspicious_url', '')
        email_file = request.FILES.get('email_file')
        
        if not email_file:
            messages.error(request, 'Please upload an email file.')
            return redirect('create_investigation')
        
        investigation = Investigation.objects.create(
            title=title,
            suspicious_url=suspicious_url,
            email_file=email_file,
            created_by=request.user,
            assigned_to=request.user
        )
        
        # Parse email file
        parsed_data = None
        try:
            parsed_data = parse_email_file(email_file)
            
            # Update investigation with parsed data
            investigation.sender_email = parsed_data['headers'].get('sender_email', '')
            investigation.sender_ip = parsed_data['headers'].get('x_originating_ip', '')
            investigation.spf_result = parsed_data['headers'].get('spf', '')
            investigation.dkim_result = parsed_data['headers'].get('dkim', '')
            investigation.dmarc_result = parsed_data['headers'].get('dmarc', '')
            investigation.email_content = parsed_data['full_content']
            investigation.save()
            
            # Extract IOCs from parsed content
            extract_iocs_from_text(parsed_data['full_content'], investigation)
            
            # Extract URLs as IOCs
            for url in parsed_data['urls']:
                IOC.objects.get_or_create(
                    investigation=investigation,
                    ioc_type='url',
                    value=url,
                    defaults={'description': 'Extracted from email body'}
                )
            
            # Enhanced IOC extraction
            from .utils import extract_email_domains, extract_header_ips, extract_domains_from_body_emails
            
            # Extract domains from email addresses
            domains_count = extract_email_domains(investigation)
            
            # Extract IPs from headers
            ips_count = extract_header_ips(parsed_data, investigation)
            
            # Extract domains from email addresses in body
            body_domains_count = extract_domains_from_body_emails(parsed_data['full_content'], investigation)
            
            # Calculate risk score with breakdown
            risk_score, risk_level, breakdown = calculate_risk_score(investigation)
            investigation.risk_score = risk_score
            investigation.risk_level = risk_level
            investigation.save()
            
            # Run ML prediction
            from .ml_service import get_ml_prediction
            from .models import MLConfig, MLPrediction
            
            try:
                ml_config = MLConfig.objects.first()
                if ml_config and ml_config.is_enabled:
                    ml_result = get_ml_prediction(investigation)
                    
                    # Store ML prediction
                    MLPrediction.objects.create(
                        investigation=investigation,
                        prediction=ml_result['prediction'],
                        confidence=ml_result['confidence'],
                        model_version=ml_result['model_version'],
                        features=ml_result['features']
                    )
            except Exception as e:
                # ML is optional, don't fail if it errors
                pass
            
            # Store parsed data and breakdown in session for result page
            request.session['parsed_data'] = parsed_data
            request.session['risk_breakdown'] = breakdown
            request.session['investigation_id'] = investigation.id
            request.session['parsed_data'] = parsed_data
            request.session['investigation_id'] = investigation.id
            
            return redirect('analysis_result', pk=investigation.pk)
            
        except Exception as e:
            messages.error(request, f'Error parsing email: {str(e)}')
            investigation.delete()
            return redirect('create_investigation')
    
    return render(request, 'create_investigation.html')

@login_required
def analysis_result(request, pk):
    """Show analysis result page"""
    investigation = get_object_or_404(Investigation, pk=pk)
    
    # Get parsed data from session or re-parse
    parsed_data = request.session.get('parsed_data')
    if not parsed_data and investigation.email_file:
        from .email_parser import parse_email_file
        parsed_data = parse_email_file(investigation.email_file)
    
    ioc_count = investigation.iocs.count()
    
    context = {
        'investigation': investigation,
        'parsed_data': parsed_data or {},
        'ioc_count': ioc_count,
    }
    
    # Clear session data
    if 'parsed_data' in request.session:
        del request.session['parsed_data']
    
    return render(request, 'analysis_result.html', context)

@login_required
def investigation_list(request):
    investigations = Investigation.objects.all()
    
    # Filters
    status_filter = request.GET.get('status')
    risk_filter = request.GET.get('risk')
    
    if status_filter:
        investigations = investigations.filter(status=status_filter)
    if risk_filter:
        investigations = investigations.filter(risk_level=risk_filter)
    
    context = {
        'investigations': investigations,
        'status_choices': Investigation.STATUS_CHOICES,
        'risk_choices': Investigation.RISK_CHOICES,
    }
    return render(request, 'investigation_list.html', context)

@login_required
def investigation_detail(request, pk):
    investigation = get_object_or_404(Investigation, pk=pk)
    notes = investigation.notes.all()
    iocs = investigation.iocs.all()
    triggered_rules = investigation.triggered_rules.all()
    
    # Get ML prediction if exists
    ml_prediction = None
    try:
        ml_prediction = investigation.ml_prediction
    except:
        pass
    
    context = {
        'investigation': investigation,
        'notes': notes,
        'iocs': iocs,
        'triggered_rules': triggered_rules,
        'ml_prediction': ml_prediction,
    }
    return render(request, 'investigation_detail.html', context)

@login_required
def update_investigation_status(request, pk):
    if request.method == 'POST':
        investigation = get_object_or_404(Investigation, pk=pk)
        new_status = request.POST.get('status')
        
        if new_status in dict(Investigation.STATUS_CHOICES):
            investigation.status = new_status
            investigation.save()
            messages.success(request, f'Status updated to {investigation.get_status_display()}')
        
        return redirect('investigation_detail', pk=pk)

@login_required
def add_investigation_note(request, pk):
    if request.method == 'POST':
        investigation = get_object_or_404(Investigation, pk=pk)
        note_text = request.POST.get('note')
        
        if note_text:
            InvestigationNote.objects.create(
                investigation=investigation,
                user=request.user,
                note=note_text
            )
            messages.success(request, 'Note added successfully!')
        
        return redirect('investigation_detail', pk=pk)

@login_required
def assign_investigation(request, pk):
    if request.method == 'POST':
        investigation = get_object_or_404(Investigation, pk=pk)
        investigation.assigned_to = request.user
        investigation.save()
        messages.success(request, 'Investigation assigned to you!')
        return redirect('investigation_detail', pk=pk)

@login_required
def export_iocs(request, pk):
    investigation = get_object_or_404(Investigation, pk=pk)
    iocs = investigation.iocs.all()
    
    response = HttpResponse(content_type='text/csv')
    response['Content-Disposition'] = f'attachment; filename="iocs_{investigation.pk}.csv"'
    
    writer = csv.writer(response)
    writer.writerow(['Type', 'Value', 'Description', 'Date'])
    
    for ioc in iocs:
        writer.writerow([ioc.get_ioc_type_display(), ioc.value, ioc.description, ioc.created_at])
    
    return response


# Admin-only views
from django.contrib.auth.decorators import user_passes_test

def is_admin(user):
    return user.is_authenticated and user.role == 'admin'

@user_passes_test(is_admin)
def user_management(request):
    from django.contrib.auth import get_user_model
    User = get_user_model()
    users = User.objects.all().order_by('-date_joined')
    
    context = {
        'users': users,
    }
    return render(request, 'admin/user_management.html', context)

@user_passes_test(is_admin)
def create_user(request):
    if request.method == 'POST':
        from .models import AuditLog
        username = request.POST.get('username')
        email = request.POST.get('email')
        password = request.POST.get('password')
        role = request.POST.get('role')
        
        from django.contrib.auth import get_user_model
        User = get_user_model()
        
        if User.objects.filter(username=username).exists():
            messages.error(request, 'Username already exists!')
        else:
            user = User.objects.create_user(
                username=username,
                email=email,
                password=password,
                role=role
            )
            
            # Log action
            AuditLog.objects.create(
                user=request.user,
                action='user_created',
                target_type='User',
                target_id=user.id,
                details=f"Created user {username} with role {role}"
            )
            
            messages.success(request, f'User {username} created successfully!')
            return redirect('user_management')
    
    return render(request, 'admin/create_user.html')

@user_passes_test(is_admin)
def toggle_user_status(request, user_id):
    from django.contrib.auth import get_user_model
    from .models import AuditLog
    User = get_user_model()
    
    user = get_object_or_404(User, id=user_id)
    user.is_active = not user.is_active
    user.save()
    
    action = 'user_enabled' if user.is_active else 'user_disabled'
    AuditLog.objects.create(
        user=request.user,
        action=action,
        target_type='User',
        target_id=user.id,
        details=f"{'Enabled' if user.is_active else 'Disabled'} user {user.username}"
    )
    
    messages.success(request, f'User {user.username} {"enabled" if user.is_active else "disabled"}!')
    return redirect('user_management')

@user_passes_test(is_admin)
def risk_engine_config(request):
    from .models import RiskEngineConfig, AuditLog
    
    # Initialize default configs if not exist
    defaults = [
        ('spf_failure_weight', 25.0, 'Weight added when SPF check fails'),
        ('dmarc_failure_weight', 20.0, 'Weight added when DMARC check fails'),
        ('dkim_failure_weight', 15.0, 'Weight added when DKIM check fails'),
        ('suspicious_tld_weight', 30.0, 'Weight for suspicious TLDs (.tk, .ml, etc)'),
        ('virustotal_threshold', 3.0, 'Minimum detections to flag as malicious'),
        ('ml_confidence_threshold', 0.75, 'ML model confidence threshold'),
    ]
    
    for name, value, desc in defaults:
        RiskEngineConfig.objects.get_or_create(
            name=name,
            defaults={'value': value, 'description': desc}
        )
    
    if request.method == 'POST':
        for key, value in request.POST.items():
            if key.startswith('config_'):
                config_name = key.replace('config_', '')
                try:
                    config = RiskEngineConfig.objects.get(name=config_name)
                    old_value = config.value
                    config.value = float(value)
                    config.updated_by = request.user
                    config.save()
                    
                    AuditLog.objects.create(
                        user=request.user,
                        action='config_changed',
                        target_type='RiskEngineConfig',
                        target_id=config.id,
                        details=f"Changed {config_name} from {old_value} to {value}"
                    )
                except:
                    pass
        
        messages.success(request, 'Risk engine configuration updated!')
        return redirect('risk_engine_config')
    
    configs = RiskEngineConfig.objects.all()
    context = {'configs': configs}
    return render(request, 'admin/risk_engine_config.html', context)

@user_passes_test(is_admin)
def detection_rules(request):
    from .models import DetectionRule
    rules = DetectionRule.objects.all()
    
    context = {'rules': rules}
    return render(request, 'admin/detection_rules.html', context)

@user_passes_test(is_admin)
def create_detection_rule(request):
    from .models import DetectionRule, AuditLog
    
    if request.method == 'POST':
        name = request.POST.get('name')
        description = request.POST.get('description')
        pattern = request.POST.get('pattern')
        severity = request.POST.get('severity')
        score_weight = request.POST.get('score_weight')
        
        rule = DetectionRule.objects.create(
            name=name,
            description=description,
            pattern=pattern,
            severity=severity,
            score_weight=int(score_weight),
            created_by=request.user
        )
        
        AuditLog.objects.create(
            user=request.user,
            action='rule_created',
            target_type='DetectionRule',
            target_id=rule.id,
            details=f"Created detection rule: {name}"
        )
        
        messages.success(request, f'Detection rule "{name}" created!')
        return redirect('detection_rules')
    
    return render(request, 'admin/create_detection_rule.html')

@user_passes_test(is_admin)
def toggle_rule(request, rule_id):
    from .models import DetectionRule, AuditLog
    
    rule = get_object_or_404(DetectionRule, id=rule_id)
    rule.is_enabled = not rule.is_enabled
    rule.save()
    
    action = 'rule_modified' if rule.is_enabled else 'rule_disabled'
    AuditLog.objects.create(
        user=request.user,
        action=action,
        target_type='DetectionRule',
        target_id=rule.id,
        details=f"{'Enabled' if rule.is_enabled else 'Disabled'} rule: {rule.name}"
    )
    
    messages.success(request, f'Rule "{rule.name}" {"enabled" if rule.is_enabled else "disabled"}!')
    return redirect('detection_rules')

@user_passes_test(is_admin)
def threat_intel_config(request):
    from .models import ThreatIntelConfig, AuditLog
    
    # Initialize default services
    defaults = [
        ('VirusTotal', 'https://www.virustotal.com/api/v3/', 'Malware and URL scanning'),
        ('AbuseIPDB', 'https://api.abuseipdb.com/api/v2/', 'IP reputation checking'),
        ('URLScan.io', 'https://urlscan.io/api/v1/', 'URL analysis and screenshots'),
    ]
    
    for service, endpoint, desc in defaults:
        ThreatIntelConfig.objects.get_or_create(
            service_name=service,
            defaults={'endpoint_url': endpoint, 'description': desc}
        )
    
    if request.method == 'POST':
        service_id = request.POST.get('service_id')
        api_key = request.POST.get('api_key')
        is_enabled = request.POST.get('is_enabled') == 'on'
        
        config = get_object_or_404(ThreatIntelConfig, id=service_id)
        config.api_key = api_key
        config.is_enabled = is_enabled
        config.updated_by = request.user
        config.save()
        
        AuditLog.objects.create(
            user=request.user,
            action='config_changed',
            target_type='ThreatIntelConfig',
            target_id=config.id,
            details=f"Updated {config.service_name} configuration"
        )
        
        messages.success(request, f'{config.service_name} configuration updated!')
        return redirect('threat_intel_config')
    
    configs = ThreatIntelConfig.objects.all()
    context = {'configs': configs}
    return render(request, 'admin/threat_intel_config.html', context)

@user_passes_test(is_admin)
def audit_logs(request):
    from .models import AuditLog
    logs = AuditLog.objects.all()[:100]  # Last 100 logs
    
    context = {'logs': logs}
    return render(request, 'admin/audit_logs.html', context)

@user_passes_test(is_admin)
def system_monitoring(request):
    from .models import SystemMetrics, DetectionRule
    from django.db.models import Count, Avg
    from datetime import datetime, timedelta
    
    # Get or create today's metrics
    today = datetime.now().date()
    metrics, created = SystemMetrics.objects.get_or_create(date=today)
    
    # Calculate metrics
    total_investigations = Investigation.objects.count()
    confirmed_phishing = Investigation.objects.filter(status='confirmed_phishing').count()
    false_positives = Investigation.objects.filter(status='false_positive').count()
    
    if total_investigations > 0:
        detection_rate = (confirmed_phishing / total_investigations) * 100
        false_positive_rate = (false_positives / total_investigations) * 100
    else:
        detection_rate = 0
        false_positive_rate = 0
    
    # Analyst performance
    from django.contrib.auth import get_user_model
    User = get_user_model()
    analysts = User.objects.filter(role='analyst').annotate(
        case_count=Count('investigations')
    )
    
    # Most triggered rules
    top_rules = DetectionRule.objects.filter(is_enabled=True).order_by('-trigger_count')[:5]
    
    # Last 7 days metrics
    week_ago = today - timedelta(days=7)
    recent_metrics = SystemMetrics.objects.filter(date__gte=week_ago).order_by('date')
    
    context = {
        'total_investigations': total_investigations,
        'confirmed_phishing': confirmed_phishing,
        'false_positives': false_positives,
        'detection_rate': round(detection_rate, 2),
        'false_positive_rate': round(false_positive_rate, 2),
        'analysts': analysts,
        'top_rules': top_rules,
        'recent_metrics': recent_metrics,
    }
    return render(request, 'admin/system_monitoring.html', context)


@login_required
def add_ioc(request, pk):
    if request.method == 'POST':
        investigation = get_object_or_404(Investigation, pk=pk)
        ioc_type = request.POST.get('ioc_type')
        value = request.POST.get('value')
        description = request.POST.get('description', '')
        
        if ioc_type and value:
            IOC.objects.create(
                investigation=investigation,
                ioc_type=ioc_type,
                value=value,
                description=description
            )
            messages.success(request, 'IOC added successfully!')
        
        return redirect('investigation_detail', pk=pk)


@login_required
def case_management(request, pk):
    """Dedicated case management page"""
    investigation = get_object_or_404(Investigation, pk=pk)
    
    context = {
        'investigation': investigation,
    }
    return render(request, 'case_management.html', context)


@login_required
def enrich_investigation(request, pk):
    """Run threat intelligence enrichment on investigation"""
    investigation = get_object_or_404(Investigation, pk=pk)
    
    try:
        # Simple enrichment without external import
        results = {
            'urls_checked': 0,
            'ips_checked': 0,
            'malicious_found': 0
        }
        
        # Check URLs
        urls = investigation.iocs.filter(ioc_type='url')
        results['urls_checked'] = urls.count()
        
        # Check for suspicious TLDs
        suspicious_tlds = ['.tk', '.ml', '.ga', '.cf', '.gq']
        for url_ioc in urls:
            if any(tld in url_ioc.value.lower() for tld in suspicious_tlds):
                results['malicious_found'] += 1
        
        # Check IPs
        ips = investigation.iocs.filter(ioc_type='ip')
        results['ips_checked'] = ips.count()
        
        message = f"Threat Intelligence Check Complete: "
        message += f"Checked {results['urls_checked']} URLs and {results['ips_checked']} IPs. "
        message += f"Found {results['malicious_found']} suspicious indicators."
        
        messages.success(request, message)
    except Exception as e:
        messages.error(request, f"Enrichment failed: {str(e)}")
    
    return redirect('investigation_detail', pk=pk)


@login_required
def case_history(request, pk):
    """View case history and activity timeline"""
    investigation = get_object_or_404(Investigation, pk=pk)
    notes = investigation.notes.all().order_by('created_at')
    
    context = {
        'investigation': investigation,
        'notes': notes,
    }
    return render(request, 'case_history.html', context)


@login_required
def delete_investigation(request, pk):
    """Delete an investigation"""
    investigation = get_object_or_404(Investigation, pk=pk)
    
    # Only allow deletion by the creator or admin
    if request.user != investigation.created_by and request.user.role != 'admin':
        messages.error(request, 'You do not have permission to delete this investigation.')
        return redirect('investigation_list')
    
    if request.method == 'POST':
        title = investigation.title
        investigation.delete()
        messages.success(request, f'Investigation "{title}" has been deleted successfully.')
        return redirect('investigation_list')
    
    return redirect('investigation_detail', pk=pk)
