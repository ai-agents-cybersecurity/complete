import os
import requests
import json

webhook_url = os.environ["SLACK_WEBHOOK"]
message = {
    "text": "*High Severity Alert*\nIP: 203.0.113.5\nUser: alice@example.com\nRecommended actions: isolate host, reset credentials"
}

response = requests.post(webhook_url, data=json.dumps(message), headers={"Content-Type": "application/json"})
if response.status_code != 200:
    raise ValueError(f"Request to Slack returned {response.status_code}, the response is: {response.text}")
