import numpy as np
from sklearn.ensemble import IsolationForest

# Synthetic normal behavior: session length (minutes), files accessed
rng = np.random.RandomState(42)
normal_sessions = rng.normal(loc=[30, 5], scale=[5, 2], size=(100, 2))

# Inject anomalies: unusually long sessions with high file access
anomalous_sessions = rng.normal(loc=[90, 20], scale=[5, 3], size=(5, 2))

X = np.vstack((normal_sessions, anomalous_sessions))

# Train Isolation Forest
clf = IsolationForest(contamination=0.05, random_state=42)
clf.fit(X)

# Predict anomalies (-1 = anomaly, 1 = normal)
labels = clf.predict(X)

for point, label in zip(X, labels):
    if label == -1:
        print(f"Anomaly: session={point[0]:.1f}m, files={point[1]:.1f}")
