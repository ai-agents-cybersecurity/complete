import pandas as pd
import numpy as np
from datetime import datetime, timedelta
from sklearn.ensemble import RandomForestClassifier, GradientBoostingClassifier
from sklearn.preprocessing import StandardScaler
from sklearn.model_selection import train_test_split, cross_val_score
from sklearn.metrics import classification_report, roc_auc_score
import xgboost as xgb
import joblib
import warnings
warnings.filterwarnings('ignore')

class PredictiveThreatModel:
    def __init__(self):
        self.models = {}
        self.scalers = {}
        self.feature_columns = []
        self.prediction_history = []

    def prepare_vulnerability_features(self, df):
        """Prepare features for vulnerability exploitation prediction"""
        features = df.copy()

        # Time-based features
        features['days_since_disclosure'] = (datetime.now() - pd.to_datetime(features['published_date'])).dt.days
        features['is_recent'] = (features['days_since_disclosure'] <= 30).astype(int)

        # CVSS features
        features['cvss_high'] = (features['cvss_score'] >= 8.0).astype(int)
        features['cvss_critical'] = (features['cvss_score'] >= 9.0).astype(int)

        # Exploit availability features  
        features['has_poc'] = features['proof_of_concept_available'].astype(int)
        features['exploit_maturity_score'] = features['exploit_maturity'].map({
            'Unproven': 0, 'Proof of Concept': 1, 'Functional': 2, 'High': 3
        }).fillna(0)

        # Asset context features
        features['affects_critical_assets'] = features['critical_asset_exposure'].astype(int)
        features['internet_facing'] = features['external_exposure'].astype(int)
# ... [Code continues for 227 total lines]
