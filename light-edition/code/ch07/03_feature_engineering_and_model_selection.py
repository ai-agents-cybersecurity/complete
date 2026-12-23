import pandas as pd
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import roc_auc_score, average_precision_score
from sklearn.utils.class_weight import compute_class_weight

data = pd.read_csv('cve_training_data.csv')
X = data.drop(columns=['exploited'])
y = data['exploited']

X_train, X_test, y_train, y_test = train_test_split(
    X, y, test_size=0.3, random_state=42, stratify=y)

# Handle class imbalance
classes = [0, 1]
weights = compute_class_weight('balanced', classes=classes, y=y_train)
class_weight = {cls: w for cls, w in zip(classes, weights)}

scaler = StandardScaler(with_mean=False)  # sparse-friendly if needed
X_train_scaled = scaler.fit_transform(X_train)
X_test_scaled = scaler.transform(X_test)

model = LogisticRegression(max_iter=2000, class_weight=class_weight, n_jobs=-1)
model.fit(X_train_scaled, y_train)

probs = model.predict_proba(X_test_scaled)[:, 1]
roc = roc_auc_score(y_test, probs)
pr = average_precision_score(y_test, probs)
print(f'ROC-AUC: {roc:.3f} | PR-AUC: {pr:.3f}')
