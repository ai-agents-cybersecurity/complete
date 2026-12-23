def create_jira_issue(finding):
    payload = {
        "fields": {
            "project": {"key": "SEC"},
            "summary": f"{finding['severity']} {finding['rule_id']} in {finding['file']}:{finding['line']}",
            "description": finding['explanation'],
            "issuetype": {"name": "Bug"},
            "labels": ["sast", finding['service']],
            "customfield_asset_crit": finding['asset_criticality']
        }
    }
    jira.post("/rest/api/2/issue", json=payload)
