from django.db import models
from django.contrib.auth.models import AbstractUser
from django.utils import timezone

class User(AbstractUser):
    ROLE_CHOICES = [
        ('analyst', 'Analyst'),
        ('admin', 'Admin'),
    ]
    role = models.CharField(max_length=10, choices=ROLE_CHOICES, default='analyst')
    
    def __str__(self):
        return f"{self.username} ({self.get_role_display()})"


class Investigation(models.Model):
    STATUS_CHOICES = [
        ('open', 'Open'),
        ('under_review', 'Under Review'),
        ('confirmed_phishing', 'Confirmed Phishing'),
        ('false_positive', 'False Positive'),
        ('closed', 'Closed'),
    ]
    
    RISK_CHOICES = [
        ('low', 'Low'),
        ('medium', 'Medium'),
        ('high', 'High'),
        ('critical', 'Critical'),
    ]
    
    title = models.CharField(max_length=255)
    email_content = models.TextField(blank=True)
    email_file = models.FileField(upload_to='emails/', blank=True, null=True)
    suspicious_url = models.URLField(blank=True)
    
    status = models.CharField(max_length=20, choices=STATUS_CHOICES, default='open')
    risk_score = models.IntegerField(default=0)
    risk_level = models.CharField(max_length=10, choices=RISK_CHOICES, default='low')
    
    assigned_to = models.ForeignKey(User, on_delete=models.SET_NULL, null=True, blank=True, related_name='investigations')
    created_by = models.ForeignKey(User, on_delete=models.CASCADE, related_name='created_investigations')
    created_at = models.DateTimeField(default=timezone.now)
    updated_at = models.DateTimeField(auto_now=True)
    
    # Analysis results
    sender_email = models.EmailField(blank=True)
    sender_ip = models.GenericIPAddressField(blank=True, null=True)
    spf_result = models.CharField(max_length=20, blank=True)
    dkim_result = models.CharField(max_length=20, blank=True)
    dmarc_result = models.CharField(max_length=20, blank=True)
    
    def __str__(self):
        return f"{self.title} - {self.get_status_display()}"
    
    class Meta:
        ordering = ['-created_at']


class InvestigationNote(models.Model):
    investigation = models.ForeignKey(Investigation, on_delete=models.CASCADE, related_name='notes')
    user = models.ForeignKey(User, on_delete=models.CASCADE)
    note = models.TextField()
    created_at = models.DateTimeField(default=timezone.now)
    
    def __str__(self):
        return f"Note by {self.user.username} on {self.investigation.title}"
    
    class Meta:
        ordering = ['-created_at']


class IOC(models.Model):
    IOC_TYPES = [
        ('ip', 'IP Address'),
        ('domain', 'Domain'),
        ('url', 'URL'),
        ('email', 'Email Address'),
        ('hash', 'File Hash'),
    ]
    
    investigation = models.ForeignKey(Investigation, on_delete=models.CASCADE, related_name='iocs')
    ioc_type = models.CharField(max_length=10, choices=IOC_TYPES)
    value = models.CharField(max_length=500)
    description = models.TextField(blank=True)
    created_at = models.DateTimeField(default=timezone.now)
    
    def __str__(self):
        return f"{self.get_ioc_type_display()}: {self.value}"
    
    class Meta:
        ordering = ['-created_at']


class RiskEngineConfig(models.Model):
    name = models.CharField(max_length=100, unique=True)
    value = models.FloatField()
    description = models.TextField()
    updated_by = models.ForeignKey(User, on_delete=models.SET_NULL, null=True)
    updated_at = models.DateTimeField(auto_now=True)
    
    def __str__(self):
        return f"{self.name}: {self.value}"
    
    class Meta:
        verbose_name = "Risk Engine Configuration"


class DetectionRule(models.Model):
    SEVERITY_CHOICES = [
        ('low', 'Low'),
        ('medium', 'Medium'),
        ('high', 'High'),
        ('critical', 'Critical'),
    ]
    
    name = models.CharField(max_length=200)
    description = models.TextField()
    pattern = models.TextField(help_text="Detection pattern or keyword")
    severity = models.CharField(max_length=10, choices=SEVERITY_CHOICES, default='medium')
    score_weight = models.IntegerField(default=10, help_text="Points added to risk score")
    is_enabled = models.BooleanField(default=True)
    created_by = models.ForeignKey(User, on_delete=models.SET_NULL, null=True, related_name='created_rules')
    created_at = models.DateTimeField(default=timezone.now)
    updated_at = models.DateTimeField(auto_now=True)
    trigger_count = models.IntegerField(default=0)
    
    def __str__(self):
        return f"{self.name} ({self.get_severity_display()})"
    
    class Meta:
        ordering = ['-severity', 'name']


class ThreatIntelConfig(models.Model):
    service_name = models.CharField(max_length=100)
    api_key = models.CharField(max_length=500, blank=True)
    is_enabled = models.BooleanField(default=False)
    endpoint_url = models.URLField(blank=True)
    description = models.TextField(blank=True)
    updated_by = models.ForeignKey(User, on_delete=models.SET_NULL, null=True)
    updated_at = models.DateTimeField(auto_now=True)
    
    def __str__(self):
        return f"{self.service_name} ({'Enabled' if self.is_enabled else 'Disabled'})"
    
    class Meta:
        verbose_name = "Threat Intelligence Configuration"


class AuditLog(models.Model):
    ACTION_CHOICES = [
        ('user_created', 'User Created'),
        ('user_disabled', 'User Disabled'),
        ('user_enabled', 'User Enabled'),
        ('password_reset', 'Password Reset'),
        ('risk_score_changed', 'Risk Score Changed'),
        ('case_closed', 'Case Closed'),
        ('case_reopened', 'Case Reopened'),
        ('rule_modified', 'Rule Modified'),
        ('rule_created', 'Rule Created'),
        ('rule_disabled', 'Rule Disabled'),
        ('config_changed', 'Configuration Changed'),
        ('status_changed', 'Status Changed'),
    ]
    
    user = models.ForeignKey(User, on_delete=models.SET_NULL, null=True)
    action = models.CharField(max_length=30, choices=ACTION_CHOICES)
    target_type = models.CharField(max_length=50, blank=True)
    target_id = models.IntegerField(blank=True, null=True)
    details = models.TextField(blank=True)
    ip_address = models.GenericIPAddressField(blank=True, null=True)
    timestamp = models.DateTimeField(default=timezone.now)
    
    def __str__(self):
        return f"{self.user.username if self.user else 'System'} - {self.get_action_display()} at {self.timestamp}"
    
    class Meta:
        ordering = ['-timestamp']


class SystemMetrics(models.Model):
    date = models.DateField(unique=True)
    total_emails_analyzed = models.IntegerField(default=0)
    threats_detected = models.IntegerField(default=0)
    false_positives = models.IntegerField(default=0)
    true_positives = models.IntegerField(default=0)
    detection_rate = models.FloatField(default=0.0)
    false_positive_rate = models.FloatField(default=0.0)
    
    def __str__(self):
        return f"Metrics for {self.date}"
    
    class Meta:
        ordering = ['-date']
        verbose_name_plural = "System Metrics"


class MLConfig(models.Model):
    """ML Model Configuration"""
    is_enabled = models.BooleanField(default=True)
    model_version = models.CharField(max_length=50, default='1.0.0')
    confidence_threshold = models.FloatField(default=0.75, help_text='Minimum confidence to flag as phishing')
    updated_by = models.ForeignKey(User, on_delete=models.SET_NULL, null=True)
    updated_at = models.DateTimeField(auto_now=True)
    
    def __str__(self):
        return f"ML Config v{self.model_version} ({'Enabled' if self.is_enabled else 'Disabled'})"
    
    class Meta:
        verbose_name = "ML Configuration"


class MLPrediction(models.Model):
    """Store ML predictions for investigations"""
    investigation = models.OneToOneField(Investigation, on_delete=models.CASCADE, related_name='ml_prediction')
    prediction = models.CharField(max_length=20)  # phishing, suspicious, legitimate
    confidence = models.FloatField()
    model_version = models.CharField(max_length=50)
    features = models.JSONField(default=dict)
    created_at = models.DateTimeField(default=timezone.now)
    
    def __str__(self):
        return f"ML: {self.prediction} ({self.confidence}%) for Investigation #{self.investigation.id}"
    
    class Meta:
        ordering = ['-created_at']


class TriggeredRule(models.Model):
    """Track which detection rules were triggered for each investigation"""
    investigation = models.ForeignKey(Investigation, on_delete=models.CASCADE, related_name='triggered_rules')
    rule = models.ForeignKey(DetectionRule, on_delete=models.CASCADE)
    score_contribution = models.IntegerField(default=0)
    matched_content = models.TextField(blank=True, help_text="The content that matched the rule")
    created_at = models.DateTimeField(default=timezone.now)
    
    def __str__(self):
        return f"{self.rule.name} triggered for Investigation #{self.investigation.id}"
    
    class Meta:
        ordering = ['-score_contribution']
