import os, json, requests

teams_webhook = os.getenv("TEAMS_WEBHOOK")
card = {
  "@type": "MessageCard",
  "@context": "http://schema.org/extensions",
  "summary": "High Severity Alert",
  "themeColor": "E81123",
  "title": "High Severity Alert",
  "text": "IP: 203.0.113.5\nUser: alice@example.com\nActions: isolate host, reset credentials"
}
resp = requests.post(teams_webhook, json=card)
resp.raise_for_status()
