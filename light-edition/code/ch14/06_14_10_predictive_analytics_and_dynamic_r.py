import pandas as pd
from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import train_test_split
from sklearn.metrics import average_precision_score

df = pd.read_csv('vuln_dataset.csv')
X = df[['cvss', 'epss', 'exploit_activity', 'asset_criticality', 'time_since_disclosure']]
y = df['exploited']  # 1 if exploited, 0 otherwise

X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.3, random_state=42)
model = LogisticRegression(max_iter=500, class_weight='balanced').fit(X_train, y_train)

probs = model.predict_proba(X_test)[:, 1]
ap = average_precision_score(y_test, probs)
print(f"Average precision: {ap:.3f}")
