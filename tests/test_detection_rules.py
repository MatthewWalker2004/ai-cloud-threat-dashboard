from src.detection_rules import (detect_root_account_activity, detect_access_key_creation, 
detect_failed_console_login, detect_s3_bucket_policy_change,detect_open_security_group,detect_cloudtrail_logging_disabled,
    detect_iam_user_created,
    detect_iam_policy_attached,)


def test_detect_root_account_activity():
    event = {
        "event_time": "2026-04-29T12:00:00Z",
        "event_source": "iam.amazonaws.com",
        "event_name": "AttachUserPolicy",
        "aws_region": "us-east-1",
        "source_ip": "198.51.100.80",
        "user_type": "Root",
        "username": "Root",
        "raw_event": {},
    }

    alert = detect_root_account_activity(event)

    assert alert is not None
    assert alert["alert_type"] == "Root account activity"
    assert alert["severity"] == "Critical"
    assert alert["risk_score"] == 10

def test_detect_access_key_creation():
    event = {
        "event_time": "2026-04-29T10:30:00Z",
        "event_source": "iam.amazonaws.com",
        "event_name": "CreateAccessKey",
        "aws_region": "us-east-1",
        "source_ip": "198.51.100.22",
        "user_type": "IAMUser",
        "username": "developer-user",
        "raw_event": {},
    }

    alert = detect_access_key_creation(event)

    assert alert is not None
    assert alert["alert_type"] == "Access Key Creation"
    assert alert["severity"] == "Medium"
    assert alert["risk_score"] == 6


def test_detect_failed_console_login():
    event = {
        "event_time": "2026-04-29T10:15:00Z",
        "event_source": "signin.amazonaws.com",
        "event_name": "ConsoleLogin",
        "aws_region": "us-east-1",
        "source_ip": "203.0.113.10",
        "user_type": "IAMUser",
        "username": "admin-user",
        "raw_event": {
            "responseElements": {
                "ConsoleLogin": "Failure"
            }
        },
    }

    alert = detect_failed_console_login(event)

    assert alert is not None
    assert alert["alert_type"] == "ConsoleLogin failure"
    assert alert["severity"] == "Low"
    assert alert["risk_score"] == 3


def test_detect_s3_bucket_policy_change():
    event = {
        "event_time": "2026-04-29T11:30:00Z",
        "event_source": "s3.amazonaws.com",
        "event_name": "PutBucketPolicy",
        "aws_region": "us-east-1",
        "source_ip": "203.0.113.77",
        "user_type": "IAMUser",
        "username": "storage-admin",
        "raw_event": {},
    }

    alert = detect_s3_bucket_policy_change(event)

    assert alert is not None
    assert alert["alert_type"] == "Bucket policy change"
    assert alert["severity"] == "High"
    assert alert["risk_score"] == 8


def test_detect_open_security_group():
    event = {
        "event_time": "2026-04-29T11:00:00Z",
        "event_source": "ec2.amazonaws.com",
        "event_name": "AuthorizeSecurityGroupIngress",
        "aws_region": "us-east-1",
        "source_ip": "192.0.2.44",
        "user_type": "IAMUser",
        "username": "cloud-admin",
        "raw_event": {
            "requestParameters": {
                "ipPermissions": {
                    "items": [
                        {
                            "ipRanges": {
                                "items": [
                                    {
                                        "cidrIp": "0.0.0.0/0"
                                    }
                                ]
                            },
                            "fromPort": 22,
                            "toPort": 22
                        }
                    ]
                }
            }
        },
    }

    alert = detect_open_security_group(event)

    assert alert is not None
    assert alert["alert_type"] == "Security Group Open to Internet"
    assert alert["severity"] == "High"
    assert alert["risk_score"] == 9


def test_does_not_detect_restricted_security_group():
    event = {
        "event_time": "2026-04-29T11:00:00Z",
        "event_source": "ec2.amazonaws.com",
        "event_name": "AuthorizeSecurityGroupIngress",
        "aws_region": "us-east-1",
        "source_ip": "192.0.2.44",
        "user_type": "IAMUser",
        "username": "cloud-admin",
        "raw_event": {
            "requestParameters": {
                "ipPermissions": {
                    "items": [
                        {
                            "ipRanges": {
                                "items": [
                                    {
                                        "cidrIp": "203.0.113.10/32"
                                    }
                                ]
                            },
                            "fromPort": 22,
                            "toPort": 22
                        }
                    ]
                }
            }
        },
    }

    alert = detect_open_security_group(event)

    assert alert is None

def test_detect_cloudtrail_logging_disabled():
    event = {
        "event_time": "2026-04-29T13:15:00Z",
        "event_source": "cloudtrail.amazonaws.com",
        "event_name": "StopLogging",
        "aws_region": "us-east-1",
        "source_ip": "198.51.100.90",
        "user_type": "IAMUser",
        "username": "admin-user",
        "raw_event": {},
    }

    alert = detect_cloudtrail_logging_disabled(event)

    assert alert is not None
    assert alert["alert_type"] == "CloudTrail Logging Disabled"
    assert alert["severity"] == "Critical"
    assert alert["risk_score"] == 10

def test_detect_iam_user_created():
    event = {
        "event_time": "2026-04-29T13:45:00Z",
        "event_source": "iam.amazonaws.com",
        "event_name": "CreateUser",
        "aws_region": "us-east-1",
        "source_ip": "203.0.113.88",
        "user_type": "IAMUser",
        "username": "admin-user",
        "raw_event": {
            "requestParameters": {
                "userName": "new-temp-user"
            }
        },
    }

    alert = detect_iam_user_created(event)

    assert alert is not None
    assert alert["alert_type"] == "IAM User Created"
    assert alert["severity"] == "Medium"
    assert alert["risk_score"] == 6

def test_detect_iam_policy_attached():
    event = {
        "event_time": "2026-04-29T14:00:00Z",
        "event_source": "iam.amazonaws.com",
        "event_name": "AttachRolePolicy",
        "aws_region": "us-east-1",
        "source_ip": "203.0.113.89",
        "user_type": "IAMUser",
        "username": "admin-user",
        "raw_event": {
            "requestParameters": {
                "roleName": "DataPipelineRole",
                "policyArn": "arn:aws:iam::aws:policy/AdministratorAccess"
            }
        },
    }

    alert = detect_iam_policy_attached(event)

    assert alert is not None
    assert alert["alert_type"] == "IAM Policy Attached"
    assert alert["severity"] == "High"
    assert alert["risk_score"] == 8

def test_does_not_detect_read_only_iam_activity_as_policy_attachment():
    event = {
        "event_time": "2026-04-29T14:30:00Z",
        "event_source": "iam.amazonaws.com",
        "event_name": "ListUsers",
        "aws_region": "us-east-1",
        "source_ip": "203.0.113.92",
        "user_type": "IAMUser",
        "username": "admin-user",
        "raw_event": {},
    }

    alert = detect_iam_policy_attached(event)

    assert alert is None