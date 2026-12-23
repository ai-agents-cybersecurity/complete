from interpret.glassbox import ExplainableBoostingClassifier
from sklearn.model_selection import train_test_split
import pandas as pd

# Features engineered from DNS logs (e.g., qname_length, entropy, rrtypes_count, tld_score)
df = pd.read_csv("dns_features.csv")
X = df.drop(columns=["label"])
y = df["label"]

Xtr, Xte, ytr, yte = train_test_split(X, y, test_size=0.2, random_state=42)
ebm = ExplainableBoostingClassifier(random_state=0)
ebm.fit(Xtr, ytr)

# Global explanations: which features drive risk across the dataset?
global_expl = ebm.explain_global()
# Local explanation for a single alert
local_expl = ebm.explain_local(Xte.iloc[:1], yte.iloc[:1])
