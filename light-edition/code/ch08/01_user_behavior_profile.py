import pandas as pd
import numpy as np
from datetime import datetime, timedelta
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler
from sklearn.cluster import DBSCAN
import json
from typing import Dict, List, Tuple, Optional
from dataclasses import dataclass
from collections import defaultdict
import warnings
warnings.filterwarnings('ignore')

@dataclass
class UserBehaviorProfile:
    user_id: str
    baseline_start: datetime
    baseline_end: datetime
    login_times: List[int]  # Hours of day
    session_durations: List[float]  # Minutes
    data_volumes: List[float]  # MB transferred
    system_access_patterns: Dict[str, int]  # System -> frequency
    geographic_locations: List[str]
    device_fingerprints: List[str]
    privilege_escalations: List[datetime]
    risk_score_history: List[float]

class BehavioralBaselineEngine:
    def __init__(self, baseline_days: int = 90, anomaly_threshold: float = 0.1):
        self.baseline_days = baseline_days
        self.anomaly_threshold = anomaly_threshold
        self.user_profiles = {}
        self.models = {}
        self.scalers = {}

    def create_baseline_profile(self, user_activity_data: pd.DataFrame, user_id: str) -> UserBehaviorProfile:
        """Create behavioral baseline profile for a user"""

        # Filter data for this user and baseline period
        user_data = user_activity_data[user_activity_data['user_id'] == user_id].copy()
# ... [Code continues for 302 total lines]
