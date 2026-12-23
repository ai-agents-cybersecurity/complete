from datetime import datetime, timedelta

TTL_DAYS = 14
def should_persist(memory_item):
    if memory_item.contains_pii:  # result of DLP/regex/classifier
        return False
    if memory_item.impact_level > "low":
        return False
    return True

def purge_expired(mem_store):
    cutoff = datetime.utcnow() - timedelta(days=TTL_DAYS)
    mem_store.delete_older_than(cutoff)
