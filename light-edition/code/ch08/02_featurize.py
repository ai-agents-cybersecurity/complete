# pip install river
from river import anomaly, stats, compose, preprocessing
import math, random

# Feature builder: example transforms for hour/geo/device novelty
def featurize(event, user_profiles):
    # event = {"user": "u1", "hour": 2, "country": "SG", "device_fp": "abc", "bytes": 12000}
    profile = user_profiles.setdefault(event["user"], {"countries": set(), "devices": set(), "hour_mu": stats.Mean()})

    is_new_country = event["country"] not in profile["countries"]
    is_new_device = event["device_fp"] not in profile["devices"]

    feats = {
        "hour_sin": math.sin(2 * math.pi * event["hour"] / 24),
        "hour_cos": math.cos(2 * math.pi * event["hour"] / 24),
        "new_country": 1.0 if is_new_country else 0.0,
        "new_device": 1.0 if is_new_device else 0.0,
        "bytes_log": math.log1p(event.get("bytes", 0))
    }

    # Update profile after computing novelty
    profile["countries"].add(event["country"])
    profile["devices"].add(event["device_fp"])
    profile["hour_mu"].update(event["hour"])

    return feats

# Online model
hsts = anomaly.HalfSpaceTrees(seed=42, n_trees=25, height=15, window_size=250)
scaler = preprocessing.StandardScaler()
model = compose.Pipeline(scaler, hsts)

user_profiles = {}
threshold = 0.7  # tune via evals

def on_event(event):
    x = featurize(event, user_profiles)
    score = model.score_one(x)
    model.learn_one(x)  # update online
    if score > threshold:
        return {"risk": score, "reason": "behavioral anomaly"}
    return None

# Stream mock events
for i in range(1000):
    e = {"user": "u1", "hour": random.randint(8, 18), "country": "US", "device_fp": "corp-laptop", "bytes": random.randint(1000, 100000)}
    _ = on_event(e)

# Inject anomaly
anomaly_event = {"user": "u1", "hour": 2, "country": "SG", "device_fp": "unknown", "bytes": 50_000_000}
print(on_event(anomaly_event))
