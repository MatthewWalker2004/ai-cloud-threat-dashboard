from pathlib import Path
import json

file_path = "data/sample.cloudtrail.json"

def load_cloudtrail_logs(file_path):

    # Loads CloudTrail logs from a JSON file and returns the list of records.
    
    with open (file_path, 'r') as file:
        data = json.load(file)
    records = data.get('Records', [])
    return records


def normalize_event(event):
    user_identity = event.get("userIdentity", {})

    #normalised record data to extract required data objects

    normalized_event = {
        "event_time": event.get("eventTime"),
        "event_source": event.get("eventSource"),
        "event_name": event.get("eventName"),
        "aws_region": event.get("awsRegion"),
        "source_ip": event.get("sourceIPAddress"),
        "user_type": user_identity.get("type"),
        "username": user_identity.get("userName", "Unknown"),
        "raw_event": event,
    }

    return normalized_event


def parse_cloudtrail_logs(file_path):
    records = load_cloudtrail_logs(file_path)
    parsed_events = []
    for record in records:      
        clean_event = normalize_event(record)
        parsed_events.append(clean_event)
    return parsed_events