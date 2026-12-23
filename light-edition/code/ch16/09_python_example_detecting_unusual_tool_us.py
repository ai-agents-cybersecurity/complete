import pandas as pd
from sklearn.ensemble import IsolationForest

# Log data: each row records a tool call with features like tool name,
# duration, tokens used, and success flag
logs = pd.read_csv('agent_tool_logs.csv')
features = logs[['duration_ms', 'tokens_used', 'success']]

# Train an Isolation Forest for anomaly detection
iso = IsolationForest(contamination=0.01, random_state=42)
logs['score'] = iso.fit_predict(features)

# Flag anomalies where score = -1
anomalies = logs[logs['score'] == -1]
print(f"Detected {len(anomalies)} anomalous tool invocations")
