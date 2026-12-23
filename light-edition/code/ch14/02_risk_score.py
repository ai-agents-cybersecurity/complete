def risk_score(cvss, epss, kev, asset_criticality, exposure):
    base = 0.5*cvss/10 + 0.3*epss + 0.2*asset_criticality
    if kev: base += 0.3
    if exposure == "internet": base += 0.2
    return min(base, 1.0)

if risk_score(cvss=9.0, epss=0.7, kev=True, asset_criticality=0.9, exposure="internet") > 0.7:
    create_ticket(playbook="patch-and-verify", HITL=True, rollback="snapshot-123")
