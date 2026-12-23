from functools import lru_cache
import time, hashlib

def key(prompt): return hashlib.sha256(prompt.encode()).hexdigest()

CACHE_TTL = 600
STORE = {}

def cached_llm(prompt):
    k = key(prompt)
    now = time.time()
    if k in STORE and now - STORE[k]["ts"] < CACHE_TTL:
        return STORE[k]["res"]
    res = llm_call(prompt)
    STORE[k] = {"res":res, "ts":now}
    return res
