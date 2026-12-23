from sklearn.calibration import CalibratedClassifierCV, calibration_curve
from sklearn.metrics import brier_score_loss

cal = CalibratedClassifierCV(model, cv=3, method='isotonic')
cal.fit(X_train_scaled, y_train)

probs_cal = cal.predict_proba(X_test_scaled)[:, 1]
brier = brier_score_loss(y_test, probs_cal)
print(f'Brier score: {brier:.4f}')

# Simple threshold tuning for Top-N
X_test_df = X_test.copy()
X_test_df['prob'] = probs_cal
X_test_df['label'] = y_test.values
topn = X_test_df.sort_values('prob', ascending=False).head(500)
precision_topn = topn['label'].mean()
print(f'Precision @ Top-500: {precision_topn:.3f}')
