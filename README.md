# 🛡️ Phishing Detection & Email Analysis System

Enterprise-level phishing detection system with role-based authentication and advanced admin controls.

## Features

### Analyst Features
- ✅ Role-based authentication (Admin / Analyst)
- ✅ Investigation management (Create, View, Update)
- ✅ Email analysis with risk scoring
- ✅ **Automatic IOC Extraction** - Extracts IPs, domains, URLs, emails from content
- ✅ **Manual IOC Addition** - Add IOCs manually to investigations
- ✅ **IOC Export to CSV** - Export all IOCs for threat intelligence
- ✅ Case status management
- ✅ Investigation notes and collaboration
- ✅ Dashboard with analytics

### Admin Features
- ✅ **User Management** - Create analysts, assign roles, disable users
- ✅ **Risk Engine Configuration** - Adjust SPF/DMARC/DKIM weights, ML thresholds
- ✅ **Detection Rules Management** - Create, enable/disable, modify detection rules
- ✅ **Threat Intelligence Config** - Configure VirusTotal, AbuseIPDB, URLScan.io
- ✅ **System Monitoring** - Detection rates, analyst performance, rule triggers
- ✅ **Audit Logs** - Track all system changes and user actions

## Quick Start

### 1. Run Migrations
```bash
python manage.py makemigrations
python manage.py migrate
```

### 2. Create Demo Users
```bash
python manage.py create_demo_users
```

This creates:
- **Admin**: username: `admin`, password: `admin123`
- **Analyst**: username: `analyst`, password: `analyst123`

### 3. Initialize Admin Data
```bash
python manage.py init_admin_data
```

This initializes:
- Risk engine configuration defaults
- Detection rules (5 pre-configured rules)
- Threat intelligence service configurations

### 4. Start Server
```bash
python manage.py runserver
```

### 5. Access the System
Open your browser and go to: `http://127.0.0.1:8000/`

## User Roles

### Admin
- Full system access
- User management
- Risk engine configuration
- Detection rule management
- Threat intelligence configuration
- System monitoring and audit logs

### Analyst
- Email analysis and investigation
- Case management
- Investigation notes
- IOC export
- Limited to operational tasks

## Admin Panel Features

### 1. User Management
- Create new analyst accounts
- Enable/disable users
- View all system users

### 2. Risk Engine Configuration
- SPF failure weight (default: 25)
- DMARC failure weight (default: 20)
- DKIM failure weight (default: 15)
- Suspicious TLD weight (default: 30)
- VirusTotal threshold (default: 3)
- ML confidence threshold (default: 0.75)

### 3. Detection Rules
Pre-configured rules:
- Urgent Action Required
- Verify Account
- Suspicious Links
- Password Reset
- Prize/Lottery Scam

### 4. Threat Intelligence
Supported services:
- VirusTotal (malware/URL scanning)
- AbuseIPDB (IP reputation)
- URLScan.io (URL analysis)

### 5. System Monitoring
- Total investigations
- Detection rate
- False positive rate
- Analyst performance metrics
- Most triggered rules

### 6. Audit Logs
Tracks:
- User creation/modification
- Risk score changes
- Case status changes
- Rule modifications
- Configuration changes

## Architecture

```
phishing_soc/
├── analyzer/              # Main application
│   ├── models.py         # Data models
│   ├── views.py          # Business logic
│   ├── admin.py          # Django admin config
│   └── management/       # Management commands
├── templates/            # HTML templates
│   ├── login.html
│   ├── dashboard.html
│   ├── admin_dashboard.html
│   └── admin/           # Admin panel templates
└── phishing_soc/        # Project settings
```

## Next Steps

The system is ready for:
- Email parsing integration
- ML model integration
- Real-time threat intelligence lookups
- Advanced reporting features
- Email header analysis
- Attachment scanning
