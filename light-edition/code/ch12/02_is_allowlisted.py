import ipaddress, time
allow-list = {"203.0.113.0/24", "198.51.100.0/24"}
def is_allowlisted(ip):
    return any(ipaddress.ip_address(ip) in ipaddress.ip_network(net) for net in allow-list)

def should_auto_close(alert):
    return (alert.get("asset_criticality") in ["Low","Medium"]
            and is_allowlisted(alert.get("src_ip","0.0.0.0"))
            and alert.get("behavior_score",0) < 0.2)

def auto_close(alert, ticket_client):
    ticket_client.add_comment(alert["ticket_id"], f"Auto-closed (benign scanner). Time={time.time()}")
    ticket_client.close(alert["ticket_id"], resolution="False Positive")
