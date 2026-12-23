import time
STATE = {"failures":0,"calls":0,"opened_until":0}

def call_with_breaker(fn, *args, **kwargs):
    now = time.time()
    if now < STATE["opened_until"]:
        raise RuntimeError("Circuit open")
    try:
        STATE["calls"] += 1
        res = fn(*args, **kwargs)
        STATE["failures"] = 0
        return res
    except Exception:
        STATE["failures"] += 1
        if STATE["failures"] >= 5:
            STATE["opened_until"] = now + 60  # 1 minute cool-off
        raise
