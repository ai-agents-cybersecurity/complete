import requests, os

def macp_allow(tool, ctx):
    opa = os.getenv("OPA_URL","http://localhost:8181/v1/data/macp/allow")
    payload = {"input":{"tool":tool,"context":ctx}}
    r = requests.post(opa, json=payload, timeout=2)
    r.raise_for_status()
    return r.json().get("result", False)

ctx = {"severity":"High","oversight":"HITL","approver":"analystA"}
if macp_allow("isolate_host", ctx):
    soar.isolate_host(host_id)
else:
    raise PermissionError("MACP denied isolate_host")
