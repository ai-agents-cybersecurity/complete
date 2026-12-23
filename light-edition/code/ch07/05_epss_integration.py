import requests
import pandas as pd
import json
from datetime import datetime, timedelta
import matplotlib.pyplot as plt
import seaborn as sns
from typing import Dict, List, Tuple
import warnings
warnings.filterwarnings('ignore')

class EPSSIntegration:
    def __init__(self):
        self.epss_url = "https://api.first.org/data/v1/epss"
        self.data_cache = {}
        self.last_update = None

    def fetch_epss_data(self, cve_list: List[str] = None, days_back: int = 7) -> pd.DataFrame:
        """Fetch EPSS data for specific CVEs or recent entries"""
        try:
            if cve_list:
                # Fetch specific CVEs
                cve_param = ",".join(cve_list)
                url = f"{self.epss_url}?cve={cve_param}"
            else:
                # Fetch recent entries
                date_param = (datetime.now() - timedelta(days=days_back)).strftime('%Y-%m-%d')
                url = f"{self.epss_url}?date-gte={date_param}"

            response = requests.get(url, timeout=30)
            response.raise_for_status()

            data = response.json()
            if 'data' not in data:
                return pd.DataFrame()

            df = pd.DataFrame(data['data'])
            df['epss'] = df['epss'].astype(float)
            df['percentile'] = df['percentile'].astype(float)
            df['date'] = pd.to_datetime(df['date'])

# ... [Code continues for 174 total lines]
