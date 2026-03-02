# ML Model Logic - Phishing Detection

## Overview
The ML model uses a weighted scoring system that combines triggered detection rules with content analysis to predict if an email is phishing.

## Classification Thresholds
- **≥50%** = PHISHING (High confidence threat)
- **30-49%** = SUSPICIOUS (Potential threat)
- **<30%** = LEGITIMATE (Low threat)

## Feature Weights (Total: 100%)

### 1. Triggered Detection Rules (40% - HIGHEST PRIORITY)
This is the most important feature - it directly uses the rules that were triggered during analysis.

**Scoring:**
- Each HIGH severity rule triggered: +15% to score
- Each MEDIUM severity rule triggered: +8% to score
- Maximum contribution: 40%

**Example:**
- 2 High + 1 Medium rule triggered = (2 × 15%) + (1 × 8%) = 38% from this feature alone
- With 40% weight: 38% × 0.40 = 15.2% contribution to final score

### 2. Content Analysis Features (60% combined)

#### Urgent Action Required (8%)
Detects: urgent, immediately, action required, act now, hurry, deadline, expires
- 3+ matches = 100% score → 8% contribution
- 2 matches = 70% score → 5.6% contribution
- 1 match = 40% score → 3.2% contribution

#### Verify Account (8%)
Detects: verify your account, confirm your identity, verify, confirm, validate, authenticate
- Threshold: 1.5 matches for 100% score

#### Password Reset (6%)
Detects: reset password, change password, update password, password, credentials
- Threshold: 1.5 matches for 100% score

#### Lottery/Prize Scam (12%)
Detects: won, winner, prize, lottery, claim, congratulations, million, pounds, dollars, inheritance, beneficiary, award, mega, international, notification
- 4+ matches = 100% score → 12% contribution
- 2-3 matches = 80% score → 9.6% contribution
- 1 match = 50% score → 6% contribution

#### Suspicious Links (5%)
Detects: bit.ly, tinyurl, goo.gl, ow.ly, t.co
- 1+ match = 100% score → 5% contribution

#### Suspicious TLD (6%)
Detects: .tk, .ml, .ga, .cf, .gq, .xyz, .top, .club
- In URLs or sender domain = 100% score → 6% contribution

#### Authentication Failures (2%)
Checks: SPF, DKIM, DMARC failures
- 3/3 failed = 100% score → 2% contribution
- 2/3 failed = 67% score → 1.3% contribution
- 1/3 failed = 33% score → 0.7% contribution

#### Brand Impersonation (10%)
Detects when:
- Gmail/Yahoo/Outlook sender mentions: paypal, amazon, microsoft, apple, bank, lottery, etc.
- Sender domain contains brand names: paypal-security.com, amazon-verify.com
- Detection = 100% score → 10% contribution

#### Financial Theft (1%)
Detects: bank, credit card, social security, ssn, account number, routing number, payment, billing, invoice, refund, balance, funds
- Threshold: 2 matches for 100% score

#### Threat Language (1%)
Detects: suspend, suspended, locked, disabled, terminated, blocked, restricted, unauthorized, violation, limited, frozen
- Threshold: 1.5 matches for 100% score

#### URL Count (0.5%)
- 5+ URLs = 100% score → 0.5% contribution
- 3-4 URLs = 70% score → 0.35% contribution
- 1-2 URLs = 40% score → 0.2% contribution

#### Auth Content Mismatch (0.5%)
Detects when authentication passes but content is suspicious
- 3+ suspicious indicators with passing auth = 80% score → 0.4% contribution

## Example Calculations

### Example 1: PayPal Phishing Email
**Triggered Rules:**
- Urgent Action Required (High) = 15%
- Verify Account (High) = 15%
- Suspicious Links (Medium) = 8%
- Brand Impersonation (High) = 15%
- Total: 53% × 0.40 weight = **21.2%**

**Content Features:**
- Urgent action: 3+ matches = 8% × 1.0 = **8%**
- Verify account: 4+ matches = 8% × 1.0 = **8%**
- Brand impersonation: Detected = 10% × 1.0 = **10%**
- Threat language: 3+ matches = 1% × 1.0 = **1%**
- Financial theft: 3+ matches = 1% × 1.0 = **1%**
- Suspicious TLD: .tk detected = 6% × 1.0 = **6%**
- Total content: **34%**

**Final Score: 21.2% + 34% = 55.2% → PHISHING** ✅

### Example 2: Lottery Scam Email
**Triggered Rules:**
- Prize/Lottery Scam (High) = 15%
- Urgent Action Required (High) = 15%
- Total: 30% × 0.40 weight = **12%**

**Content Features:**
- Lottery scam: 6+ matches = 12% × 1.0 = **12%**
- Urgent action: 2 matches = 8% × 0.7 = **5.6%**
- Brand impersonation: Detected = 10% × 1.0 = **10%**
- Financial theft: 2 matches = 1% × 1.0 = **1%**
- Total content: **28.6%**

**Final Score: 12% + 28.6% = 40.6% → SUSPICIOUS** ⚠️

(Note: If more rules trigger, this would easily reach 50%+ for PHISHING)

## Key Design Principles

1. **Rule-Based Foundation**: 40% weight on actual triggered rules ensures alignment with detection system
2. **Content Validation**: 60% weight on content analysis provides additional validation
3. **High Sensitivity**: Multiple paths to reach 50%+ threshold
4. **Transparent**: Each feature contribution is visible and explainable
5. **HTML-Safe**: Strips HTML tags before analysis for accurate pattern matching

## Maintenance

To adjust sensitivity:
- **More aggressive**: Increase triggered_detection_rules weight to 50%
- **More conservative**: Increase threshold from 50% to 60%
- **Add new patterns**: Update pattern lists in ml_service.py
- **Adjust rule weights**: Modify HIGH/MEDIUM rule contribution values
