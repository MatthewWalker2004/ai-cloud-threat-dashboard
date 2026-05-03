# AI-Augmented Cloud Threat Detection Dashboard

## Overview

The **AI-Augmented Cloud Threat Detection Dashboard** is a cloud security analytics project that detects suspicious AWS activity from CloudTrail-style logs.

The project parses raw security events, normalizes them into a structured format, applies rule-based detection logic, assigns severity and risk scores, and displays the results in an interactive Streamlit dashboard.

It also includes an AI explanation layer using the OpenRouter API. For each detected alert, the dashboard can generate a plain-English incident explanation that describes what happened, why it matters, a possible attack scenario, and recommended remediation steps.

---

## Problem Statement

Cloud environments generate large volumes of security logs. These logs are often difficult to review manually because they are nested, verbose, and spread across multiple AWS services.

Security teams need a way to quickly answer questions such as:

- What suspicious activity occurred?
- Which user or IP address was involved?
- How severe is the event?
- What action should be taken next?

This project addresses that problem by converting CloudTrail-style events into structured security alerts and presenting them in a dashboard designed for threat triage and investigation.

---

## Architecture

### MVP Architecture

```text
Sample CloudTrail JSON Logs
        ↓
Python Parser
        ↓
Normalized Security Events
        ↓
Detection Rules Engine
        ↓
Risk Scoring & Severity Assignment
        ↓
Streamlit Dashboard
        ↓
OpenRouter AI Explanation Layer
```

### Component Breakdown

```text
data/sample_cloudtrail.json
        │
        ▼
src/parser.py
        │
        ├── load_cloudtrail_logs()
        ├── normalize_event()
        └── parse_cloudtrail_logs()
        │
        ▼
src/detection_rules.py
        │
        ├── detect_root_account_activity()
        ├── detect_failed_console_login()
        ├── detect_access_key_creation()
        ├── detect_s3_bucket_policy_change()
        ├── detect_open_security_group()
        ├── detect_cloudtrail_logging_disabled()
        ├── detect_iam_user_created()
        ├── detect_iam_policy_attached()
        └── run_detection_rules()
        │
        ▼
dashboard/app.py
        │
        ├── Streamlit metrics
        ├── Alert table
        ├── Severity chart
        ├── Source IP chart
        ├── Sidebar filtering
        └── AI explanation section
        │
        ▼
src/ai_explainer.py
        │
        └── OpenRouter API call for incident explanation
```

---

## Features

- Parses AWS CloudTrail-style JSON logs
- Normalizes nested cloud security events into a clean structure
- Detects suspicious AWS activity using rule-based logic
- Assigns severity levels and risk scores to detected alerts
- Detects suspicious IAM, S3, EC2, CloudTrail, and authentication activity
- Displays alerts in an interactive Streamlit dashboard
- Shows summary metrics for total, critical, high, medium, and low alerts
- Visualizes alerts by severity
- Visualizes top source IP addresses
- Supports sidebar filtering by severity
- Uses OpenRouter API to generate AI-assisted incident explanations
- Includes pytest coverage for detection rules, including positive and negative test cases

---

## Detection Rules

The current MVP includes the following detection rules:

| Detection Rule | Trigger | Severity | Risk Score |
|---|---|---:|---:|
| Root Account Activity | `user_type == "Root"` | Critical | 10 |
| Failed Console Login | `ConsoleLogin` event with `Failure` result | Low | 3 |
| Access Key Created | `CreateAccessKey` event | Medium | 6 |
| S3 Policy Change | `PutBucketPolicy` or `PutBucketAcl` event | High | 8 |
| Security Group Open to Internet | `AuthorizeSecurityGroupIngress` with `0.0.0.0/0` | High | 9 |
| CloudTrail Logging Disabled | `StopLogging` or `DeleteTrail` event | Critical | 10 |
| IAM User Created | `CreateUser` event | Medium | 6 |
| IAM Policy Attached | `AttachUserPolicy`, `AttachRolePolicy`, or `PutUserPolicy` event | High | 8 |

---

## Tech Stack

| Area | Technology |
|---|---|
| Language | Python |
| Dashboard | Streamlit |
| Data Handling | pandas |
| Log Format | AWS CloudTrail-style JSON |
| AI Layer | OpenRouter API |
| Environment Variables | python-dotenv |
| Testing | pytest |

---

## Project Structure

```text
ai-cloud-threat-dashboard/
│
├── data/
│   └── sample_cloudtrail.json
│
├── src/
│   ├── parser.py
│   ├── detection_rules.py
│   ├── ai_explainer.py
│   └── __init__.py
│
├── dashboard/
│   └── app.py
│
├── tests/
│   └── test_detection_rules.py
│
├── run_pipeline.py
├── requirements.txt
├── README.md
├── .gitignore
└── .env
```

---

## How It Works

### 1. Load CloudTrail Logs

The parser reads sample CloudTrail-style JSON logs from:

```text
data/sample_cloudtrail.json
```

The `load_cloudtrail_logs()` function loads the raw records from the JSON file.

### 2. Normalize Events

The `normalize_event()` function converts each raw CloudTrail event into a cleaner dictionary.

Example normalized event:

```python
{
    "event_time": "2026-04-29T10:15:00Z",
    "event_source": "signin.amazonaws.com",
    "event_name": "ConsoleLogin",
    "aws_region": "us-east-1",
    "source_ip": "203.0.113.10",
    "user_type": "IAMUser",
    "username": "admin-user",
    "raw_event": {...}
}
```

The `raw_event` field keeps the original CloudTrail event so that deeper nested values can still be inspected by detection rules.

### 3. Run Detection Rules

The detection engine checks each parsed event against multiple detection rules.

Example:

```python
if event.get("user_type") == "Root":
    return {
        "alert_type": "Root Account Activity",
        "severity": "Critical",
        "risk_score": 10
    }
```

The `run_detection_rules()` function runs all detection rules against all parsed events and returns a list of alerts.

### 4. Display Alerts in Streamlit

The Streamlit dashboard displays:

- Alert metrics
- Severity chart
- Source IP chart
- Alert table
- Severity filters
- AI explanation section

### 5. Generate AI Explanations

The AI explanation layer sends selected alert details to the OpenRouter API.

The generated explanation includes:

- What happened
- Why the event is risky
- Possible attack scenario
- Recommended remediation steps

---

## How to Run Locally

### 1. Clone the Repository

```bash
git clone <your-repo-url>
cd ai-cloud-threat-dashboard
```

### 2. Install Dependencies

```bash
python -m pip install -r requirements.txt
```

If you are not using a virtual environment, you can still install the required packages globally or into your user Python environment.

### 3. Add Environment Variables

Create a `.env` file in the project root:

```env
OPENROUTER_API_KEY=your_openrouter_api_key_here
OPENROUTER_MODEL=openai/gpt-4o-mini
```

Do not commit this file to GitHub.

Make sure `.gitignore` includes:

```gitignore
.env
```

### 4. Test the Backend Pipeline

Run:

```bash
python run_pipeline.py
```

Expected output after the expanded sample data and detection rules:

```text
Number of alerts detected: 11
```

The exact count may vary if you change the sample dataset, but you should see alerts such as:

```text
Failed Console Login
Access Key Created
Security Group Open to Internet
S3 Policy Change
Root Account Activity
CloudTrail Logging Disabled
IAM User Created
IAM Policy Attached
```

### 5. Run the Dashboard

Run:

```bash
python -m streamlit run dashboard/app.py
```

Then open the local Streamlit URL in your browser.

---

## How to Run Tests

Run:

```bash
python -m pytest
```

The tests validate that the detection rules correctly identify suspicious events and ignore selected non-suspicious events.

Current tests include:

- Root account activity detection
- Failed console login detection
- Access key creation detection
- S3 policy change detection
- Security group open to internet detection
- Negative test for restricted security group access
- CloudTrail logging disabled detection
- IAM user creation detection
- IAM policy attachment detection
- Negative test for read-only IAM activity

Expected result:

```text
10 passed
```

If you did not add the optional negative IAM test, the expected result may be:

```text
9 passed
```

---

## AI Explanation Layer

The AI explanation feature uses OpenRouter’s OpenAI-compatible API.

The function is located in:

```text
src/ai_explainer.py
```

It sends the selected alert to the model and asks it to explain the event as a cloud security analyst.

Example alert:

```python
{
    "alert_type": "Root Account Activity",
    "severity": "Critical",
    "risk_score": 10,
    "event_name": "AttachUserPolicy",
    "source_ip": "198.51.100.80",
    "username": "Root"
}
```

Example AI output:

```text
This alert indicates that the AWS root account was used to perform an IAM-related action. This is critical because the root account has unrestricted access to the AWS account and should not be used for routine administrative tasks.

A possible attack scenario is that an attacker gained access to root credentials and attempted to modify IAM permissions.

Recommended remediation steps include verifying the activity, reviewing CloudTrail logs, ensuring MFA is enabled, rotating credentials if necessary, and avoiding root account usage for daily operations.
```

---

## Dashboard Preview

### Summary Metrics

![Dashboard Summary](assets/dashboard-summary.png)

### Alerts by Severity

![Alerts by Severity](assets/severity-chart.png)

### Top Source IPs

![Top Source IPs](assets/source-ip-chart.png)

### Detected Security Alerts

![Alert Table](assets/alert-table.png)

### AI Alert Explanation

![AI Alert Explanation](assets/ai-explanation.png)
---

## Current MVP Status

Completed:

- Parser MVP
- Detection Rules MVP
- Expanded sample CloudTrail-style dataset
- Streamlit Dashboard MVP
- OpenRouter AI Explanation MVP
- pytest coverage for core detection rules
- Positive and negative test cases for selected rules

In progress / next steps:

- Add dashboard screenshots
- Add more realistic sample logs
- Add real AWS CloudTrail ingestion
- Add GuardDuty findings
- Add Docker support
- Add deployment instructions

---

## Future Improvements

Planned improvements include:

- Ingest real AWS CloudTrail logs from S3
- Add AWS GuardDuty finding support
- Add VPC Flow Log analysis
- Store generated alerts in a database
- Add date and time filtering
- Add CSV export for alerts
- Add alert deduplication for repeated events
- Add source IP enrichment
- Add anomaly detection for unusual users, regions, or source IPs
- Add Slack, email, or SNS notifications
- Containerize the project with Docker
- Deploy the dashboard on AWS
- Add Terraform for AWS infrastructure
- Add CI testing with GitHub Actions

---

## Example CV Bullet

Built an AI-augmented cloud threat detection dashboard using Python, Streamlit, pandas, pytest, and OpenRouter API to parse AWS CloudTrail-style logs, detect suspicious IAM, S3, EC2, CloudTrail, and authentication activity, assign severity-based risk scores, validate detection rules with automated tests, and generate analyst-style incident explanations with remediation guidance.

---

## Disclaimer

This project is an educational security analytics MVP. It uses sample CloudTrail-style data and rule-based detection logic. It is not intended to replace enterprise-grade SIEM, CSPM, or SOC tooling.
