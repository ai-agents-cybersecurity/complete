from time import time
DEDUP = {}  # key -> ts
WINDOW = 300

def should_post(event_key):
    now = time()
    if event_key not in DEDUP or now - DEDUP[event_key] > WINDOW:
        DEDUP[event_key] = now
        return True
    return False
