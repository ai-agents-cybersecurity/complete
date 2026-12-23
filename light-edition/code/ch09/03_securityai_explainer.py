import pandas as pd
import numpy as np
import shap
import lime
import lime.tabular
import matplotlib.pyplot as plt
from sklearn.ensemble import RandomForestClassifier, GradientBoostingClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler
from sklearn.metrics import accuracy_score, classification_report
import warnings
warnings.filterwarnings('ignore')

class SecurityAIExplainer:
    def __init__(self):
        self.models = {}
        self.explainers = {}
        self.scalers = {}
        self.feature_names = []

    def prepare_malware_data(self, n_samples=1000):
        """Generate realistic malware detection dataset"""
        np.random.seed(42)

        # Feature categories for malware detection
        features = {}

        # API call features
        features['CreateProcess_calls'] = np.random.poisson(5, n_samples)
        features['RegCreateKey_calls'] = np.random.poisson(3, n_samples)
        features['WriteFile_calls'] = np.random.poisson(10, n_samples)
        features['InternetConnect_calls'] = np.random.poisson(2, n_samples)

        # File system features
        features['files_created'] = np.random.poisson(8, n_samples)
        features['files_deleted'] = np.random.poisson(2, n_samples)
        features['registry_modifications'] = np.random.poisson(4, n_samples)

        # Network features
# ... [Code continues for 336 total lines]
