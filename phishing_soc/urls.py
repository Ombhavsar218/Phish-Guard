"""
URL configuration for phishing_soc project.

The `urlpatterns` list routes URLs to views. For more information please see:
    https://docs.djangoproject.com/en/4.2/topics/http/urls/
Examples:
Function views
    1. Add an import:  from my_app import views
    2. Add a URL to urlpatterns:  path('', views.home, name='home')
Class-based views
    1. Add an import:  from other_app.views import Home
    2. Add a URL to urlpatterns:  path('', Home.as_view(), name='home')
Including another URLconf
    1. Import the include() function: from django.urls import include, path
    2. Add a URL to urlpatterns:  path('blog/', include('blog.urls'))
"""
from django.contrib import admin
from django.urls import path
from analyzer import views

urlpatterns = [
    path('admin/', admin.site.urls),
    path('', views.login_view, name='login'),
    path('login/', views.login_view, name='login'),
    path('logout/', views.logout_view, name='logout'),
    path('dashboard/', views.dashboard_view, name='dashboard'),
    path('admin-dashboard/', views.admin_dashboard_view, name='admin_dashboard'),
    
    # Investigations
    path('investigations/', views.investigation_list, name='investigation_list'),
    path('investigations/create/', views.create_investigation, name='create_investigation'),
    path('investigations/<int:pk>/', views.investigation_detail, name='investigation_detail'),
    path('investigations/<int:pk>/delete/', views.delete_investigation, name='delete_investigation'),
    path('investigations/<int:pk>/result/', views.analysis_result, name='analysis_result'),
    path('investigations/<int:pk>/manage/', views.case_management, name='case_management'),
    path('investigations/<int:pk>/history/', views.case_history, name='case_history'),
    path('investigations/<int:pk>/enrich/', views.enrich_investigation, name='enrich_investigation'),
    path('investigations/<int:pk>/status/', views.update_investigation_status, name='update_status'),
    path('investigations/<int:pk>/note/', views.add_investigation_note, name='add_note'),
    path('investigations/<int:pk>/assign/', views.assign_investigation, name='assign_investigation'),
    path('investigations/<int:pk>/export-iocs/', views.export_iocs, name='export_iocs'),
    path('investigations/<int:pk>/add-ioc/', views.add_ioc, name='add_ioc'),

    
    # Admin Management
    path('admin-panel/users/', views.user_management, name='user_management'),
    path('admin-panel/users/create/', views.create_user, name='create_user'),
    path('admin-panel/users/<int:user_id>/toggle/', views.toggle_user_status, name='toggle_user_status'),
    path('admin-panel/risk-engine/', views.risk_engine_config, name='risk_engine_config'),
    path('admin-panel/detection-rules/', views.detection_rules, name='detection_rules'),
    path('admin-panel/detection-rules/create/', views.create_detection_rule, name='create_detection_rule'),
    path('admin-panel/detection-rules/<int:rule_id>/toggle/', views.toggle_rule, name='toggle_rule'),
    path('admin-panel/threat-intel/', views.threat_intel_config, name='threat_intel_config'),
    path('admin-panel/audit-logs/', views.audit_logs, name='audit_logs'),
    path('admin-panel/monitoring/', views.system_monitoring, name='system_monitoring'),
    path('investigations/<int:pk>/add-ioc/', views.add_ioc, name='add_ioc'),
]
