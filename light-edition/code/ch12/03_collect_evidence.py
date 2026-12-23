def collect_evidence(edr, host_id, duration="15m"):
    procs = edr.get_process_tree(host_id, window=duration)
    nets = edr.get_netconns(host_id, window=duration)
    logs = edr.get_logs(host_id, window=duration)
    return {"processes": procs, "netconns": nets, "logs": logs}

bundle = collect_evidence(edr_client, alert["host_id"])
ticket_client.attach_json(alert["ticket_id"], "evidence.json", bundle)
chat_client.post_file(channel=alert["channel"], filename="evidence.json", content=bundle)
