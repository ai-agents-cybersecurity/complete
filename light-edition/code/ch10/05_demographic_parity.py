import numpy as np

def demographic_parity(preds, groups):
    group_vals = np.unique(groups)
    pos_rates = [np.mean(preds[groups == g]) for g in group_vals]
    return max(pos_rates) - min(pos_rates)

preds = np.array([1, 0, 1, 1, 0, 0, 1, 0])  # 1=anomalous
groups = np.array(['day', 'night', 'night', 'day', 'night', 'day', 'day', 'night'])
dp_gap = demographic_parity(preds, groups)
print(f'Demographic parity gap: {dp_gap:.2f}')
