from src.parser import parse_cloudtrail_logs
from src.detection_rules import run_detection_rules


events = parse_cloudtrail_logs("data/sample.clodtrail.json")
alerts = run_detection_rules(events)

print(f"Number of events detected: {len(events)}")
print(f"Number of alerts detected: {len(alerts)}")


for alert in alerts:
    print(alert)