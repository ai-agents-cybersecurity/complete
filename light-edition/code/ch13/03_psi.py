import numpy as np

def psi(expected, actual, bins=10, eps=1e-6):
    q = np.linspace(0, 100, bins+1)
    e, a = np.percentile(expected, q), np.percentile(actual, q)
    e_counts = np.histogram(expected, bins=e)[0] + eps
    a_counts = np.histogram(actual, bins=e)[0] + eps
    e_perc, a_perc = e_counts / e_counts.sum(), a_counts / a_counts.sum()
    return np.sum((a_perc - e_perc) * np.log(a_perc / e_perc))

# Rule of thumb: PSI < 0.1 stable; 0.1–0.25 moderate shift; > 0.25 significant
