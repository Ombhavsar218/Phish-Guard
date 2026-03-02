from django.contrib import admin
from .models import (
    User, Investigation, InvestigationNote, IOC,
    RiskEngineConfig, DetectionRule, ThreatIntelConfig,
    AuditLog, SystemMetrics
)

@admin.register(User)
class UserAdmin(admin.ModelAdmin):
    list_display = ['username', 'email', 'role', 'is_staff', 'is_active']
    list_filter = ['role', 'is_staff', 'is_active']
    search_fields = ['username', 'email']

@admin.register(Investigation)
class InvestigationAdmin(admin.ModelAdmin):
    list_display = ['id', 'title', 'status', 'risk_level', 'risk_score', 'assigned_to', 'created_at']
    list_filter = ['status', 'risk_level', 'created_at']
    search_fields = ['title', 'email_content']

@admin.register(InvestigationNote)
class InvestigationNoteAdmin(admin.ModelAdmin):
    list_display = ['investigation', 'user', 'created_at']
    list_filter = ['created_at']

@admin.register(IOC)
class IOCAdmin(admin.ModelAdmin):
    list_display = ['investigation', 'ioc_type', 'value', 'created_at']
    list_filter = ['ioc_type', 'created_at']
    search_fields = ['value']

@admin.register(RiskEngineConfig)
class RiskEngineConfigAdmin(admin.ModelAdmin):
    list_display = ['name', 'value', 'updated_by', 'updated_at']

@admin.register(DetectionRule)
class DetectionRuleAdmin(admin.ModelAdmin):
    list_display = ['name', 'severity', 'score_weight', 'is_enabled', 'trigger_count']
    list_filter = ['severity', 'is_enabled']

@admin.register(ThreatIntelConfig)
class ThreatIntelConfigAdmin(admin.ModelAdmin):
    list_display = ['service_name', 'is_enabled', 'updated_by', 'updated_at']

@admin.register(AuditLog)
class AuditLogAdmin(admin.ModelAdmin):
    list_display = ['user', 'action', 'target_type', 'timestamp']
    list_filter = ['action', 'timestamp']

@admin.register(SystemMetrics)
class SystemMetricsAdmin(admin.ModelAdmin):
    list_display = ['date', 'total_emails_analyzed', 'threats_detected', 'detection_rate']
