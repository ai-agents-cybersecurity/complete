from jsonschema import validate

SCHEMA = {
  "type":"object",
  "properties":{
    "alert_type":{"type":"string"},
    "risk_rating":{"type":"number"},
    "why":{"type":"string"},
    "evidence_refs":{"type":"array","items":{"type":"string"}},
    "mitre_techniques":{"type":"array","items":{"type":"string"}},
    "recommended_steps":{"type":"array","items":{"type":"string"}},
    "confidence":{"type":"number", "minimum":0, "maximum":1}
  },
  "required":["alert_type","risk_rating","why","recommended_steps","confidence"]
}

def post_agent_summary(summary):
    validate(instance=summary, schema=SCHEMA)
    chat_client.post_message(channel="soc-incidents", text=format_summary(summary))
