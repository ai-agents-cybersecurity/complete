# 1) Fetch alert from SIEM (Splunk example)
import requests, os, json
SPLUNK_URL = os.getenv("SPLUNK_URL")
SPLUNK_TOKEN = os.getenv("SPLUNK_TOKEN")
search = 'search index=alerts severity=high earliest=-15m | head 1 | table _raw'
resp = requests.post(f"{SPLUNK_URL}/services/search/jobs/export",
                     headers={"Authorization": f"Bearer {SPLUNK_TOKEN}"},
                     data={"search": search, "output_mode": "json"})
alert = next((json.loads(l)['result']['_raw'] for l in resp.text.splitlines() if l.strip()), "{}")

# 2) Enrich from CMDB/IdP (pseudo)
asset = {"hostname": "app-srv-23", "criticality": "High", "owner": "payments-team"}
user = {"email": "alice@example.com", "role": "SRE", "last_login_geo": "US-NY"}

# 3) Summarize with Azure OpenAI (structured format)
from openai import AzureOpenAI
client = AzureOpenAI(
    api_key=os.getenv("AZURE_OPENAI_KEY"),
    api_version="2024-02-15-preview",
    azure_endpoint=os.getenv("AZURE_OPENAI_ENDPOINT")
)
prompt = f"""
Summarize this alert and enrichment in JSON fields:
alert_type, risk_rating(1-5), why, mitre_techniques(list), recommended_playbook_steps(list).
Alert: {alert}
Asset: {asset}
User: {user}
"""
res = client.chat.completions.create(
    model=os.getenv("AZURE_OPENAI_DEPLOYMENT"),
    messages=[{"role":"user","content":prompt}],
    temperature=0.2,
    response_format={"type":"json_object"}
)
summary = json.loads(res.choices[0].message.content)
print(summary)
