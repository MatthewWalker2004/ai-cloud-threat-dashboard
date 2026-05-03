


def detect_root_account_activity(event):

    alert_dictionary = {
        "alert_type": "Root account activity",
        "severity": "Critical",
        "risk_score": 10,
        "recommended_action": "Verify the activity immediately, ensure MFA is enabled, and avoid using the root account for daily tasks.",
        "event_time": event.get("event_time"),
    "event_name": event.get("event_name"),
    "event_source": event.get("event_source"),
    "aws_region": event.get("aws_region"),
    "source_ip": event.get("source_ip"),
    "username": event.get("username"),
    "user_type": event.get("user_type")
    }

    if event.get("user_type") == "Root":
        return alert_dictionary
    else:
        return None

def detect_failed_console_login(event):

    alert_dictionary = {
             "alert_type": "ConsoleLogin failure",
        "severity": "Low",
        "risk_score": 3,
        "recommended_action": "Verify that it was you that logged in, if not contact AWS support center",
        "event_time": event.get("event_time"),
    "event_name": event.get("event_name"),
    "event_source": event.get("event_source"),
    "aws_region": event.get("aws_region"),
    "source_ip": event.get("source_ip"),
    "username": event.get("username"),
    "user_type": event.get("user_type")
    }

    raw_event = event.get("raw_event", {})
    response_elements = raw_event.get("responseElements", {})

    if  event.get("event_name") == "ConsoleLogin" and response_elements.get("ConsoleLogin") == "Failure" :
        return alert_dictionary
    else:
        return None

def detect_access_key_creation(event):

    alert_dictionary = {
        "alert_type": "Access Key Creation",
        "severity": "Medium",
        "risk_score": 6,
        "recommended_action": "New Access key created, if you did not create it contact the aws support center immediately",
        "event_time": event.get("event_time"),
        "event_name": event.get("event_name"),
        "event_source": event.get("event_source"),
        "aws_region": event.get("aws_region"),
        "source_ip": event.get("source_ip"),
        "username": event.get("username"),
        "user_type": event.get("user_type")
    }

    if event.get("event_name") == "CreateAccessKey":
        return alert_dictionary
    else:
        return None

def detect_s3_bucket_policy_change(event):

    alert_dictionary = {
        "alert_type": "Bucket policy change",
        "severity": "High",
        "risk_score": 8,
        "recommended_action": "Review the bucket permissions and confirm that no public or unintended access was granted.",
        "event_time": event.get("event_time"),
        "event_name": event.get("event_name"),
        "event_source": event.get("event_source"),
        "aws_region": event.get("aws_region"),
        "source_ip": event.get("source_ip"),
        "username": event.get("username"),
        "user_type": event.get("user_type")
    }

    if  event.get("event_name") in ["PutBucketPolicy", "PutBucketAcl"]:
        return alert_dictionary
    else:
        return None


def detect_open_security_group(event):

    alert_dicitionary = {
        "alert_type": "Security Group Open to Internet",
                    "description": "A security group rule was opened to 0.0.0.0/0.",
                    "severity": "High",
                    "risk_score": 9,
                    "recommended_action": "Restrict inbound access to trusted IP ranges and review exposed ports.",
                    "event_time": event.get("event_time"),
                    "event_name": event.get("event_name"),
                    "event_source": event.get("event_source"),
                    "aws_region": event.get("aws_region"),
                    "source_ip": event.get("source_ip"),
                    "username": event.get("username"),
                    "user_type": event.get("user_type"),
    }

    if event.get("event_name") != "AuthorizeSecurityGroupIngress":
        return None
    
    raw_event = event.get("raw_event", {})

    request_parameters = raw_event.get("requestParameters", {})
    ip_permissions = request_parameters.get("ipPermissions", {})
    permission_items = ip_permissions.get("items", [])

    for permission in permission_items:
        ip_ranges = permission.get("ipRanges", {})
        range_items = ip_ranges.get("items", [])
        for ip_range in range_items:
            if ip_range.get("cidrIp") == "0.0.0.0/0":
                return alert_dicitionary
    return None

def detect_cloudtrail_logging_disabled(event):
    alert_dictionary = {
        "alert_type": "CloudTrail Logging Disabled",
        "severity": "Critical",
        "risk_score": 10,
        "description": "CloudTrail logging was stopped or a trail was deleted.",
        "recommended_action": "Verify the activity immediately, restore CloudTrail logging if unauthorized, and review recent account activity for possible defense evasion.",
        "event_time": event.get("event_time"),
        "event_name": event.get("event_name"),
        "event_source": event.get("event_source"),
        "aws_region": event.get("aws_region"),
        "source_ip": event.get("source_ip"),
        "username": event.get("username"),
        "user_type": event.get("user_type")
    }

    if  event.get("event_name") in ["StopLogging" , "DeleteTrail"]:
        return alert_dictionary
    else:
        return None


def detect_iam_user_created(event):
    alert_dictionary = {
        "alert_type": "IAM User Created",
        "severity": "Medium",
        "risk_score": 6,
        "description": "A new IAM user was created.",
        "recommended_action": "Verify whether the IAM user was intentionally created and review the user's permissions, access keys, and recent account activity.",
        "event_time": event.get("event_time"),
        "event_name": event.get("event_name"),
        "event_source": event.get("event_source"),
        "aws_region": event.get("aws_region"),
        "source_ip": event.get("source_ip"),
        "username": event.get("username"),
        "user_type": event.get("user_type")
    }

    if event.get("event_name") == "CreateUser":
        return alert_dictionary
    else:
        return None

def detect_iam_policy_attached(event):
    alert_dictionary = {
        "alert_type": "IAM Policy Attached",
        "severity": "High",
        "risk_score": 8,
        "description": "An IAM policy was attached or an inline policy was added.",
        "recommended_action": "Review the policy change, confirm whether it was authorized, and check whether excessive permissions such as AdministratorAccess were granted.",
        "event_time": event.get("event_time"),
        "event_name": event.get("event_name"),
        "event_source": event.get("event_source"),
        "aws_region": event.get("aws_region"),
        "source_ip": event.get("source_ip"),
        "username": event.get("username"),
        "user_type": event.get("user_type")
    }

    if event.get("event_name") in ["AttachUserPolicy", "AttachRolePolicy", "PutUserPolicy"]:
        return alert_dictionary
    else:
        return None

def run_detection_rules(events):
    alerts = []

    rules = [
    detect_root_account_activity,
    detect_failed_console_login,
    detect_access_key_creation,
    detect_s3_bucket_policy_change,
    detect_open_security_group,
    detect_cloudtrail_logging_disabled,
    detect_iam_user_created,
    detect_iam_policy_attached
]
    
    for event in events:
        for rule in rules:
            alert = rule(event)
            if alert:
                alerts.append(alert)
    return alerts