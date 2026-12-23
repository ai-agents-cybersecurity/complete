def insert_embedding(text, tenant_id):
    pii = dlp_scan(text)
    if pii.detected:
        raise PolicyError("PII blocked in memory insert")
    key = kms_get_data_key(tenant_id)  # per-tenant DEK
    emb = embed(text)
    cipher = encrypt_aead(emb, key, aad={"tenant": tenant_id})
    vector_store.upsert(tenant_id, cipher)
