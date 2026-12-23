# technology_radar.py - Interactive Technology Radar for Security Leaders
import json
import math
import matplotlib.pyplot as plt
import numpy as np
from datetime import datetime, timedelta
from typing import Dict, List, Tuple
import plotly.graph_objects as go
import plotly.express as px
from dataclasses import dataclass

@dataclass
class TechRadarEntry:
    name: str
    category: str  # "Threats", "Defenses", "Tools", "Techniques"  
    ring: str     # "Adopt", "Trial", "Assess", "Hold"
    quadrant: int # 0-3 for positioning
    impact_score: float  # 1-10
    maturity_months: int # Months to mainstream adoption
    description: str
    recommendation: str

class SecurityTechnologyRadar:
    def __init__(self):
        self.entries = self.load_radar_data()
        self.rings = {
            "Adopt": {"color": "#5cb85c", "radius": 130},
            "Trial": {"color": "#5bc0de", "radius": 220}, 
            "Assess": {"color": "#f0ad4e", "radius": 310},
            "Hold": {"color": "#d9534f", "radius": 400}
        }

        self.quadrants = {
            0: {"name": "AI Threats & Adversarial Techniques", "angle_start": 0, "angle_end": 90},
            1: {"name": "Defensive AI & Automation", "angle_start": 90, "angle_end": 180},
            2: {"name": "Platform & Infrastructure", "angle_start": 180, "angle_end": 270}, 
            3: {"name": "Processes & Governance", "angle_start": 270, "angle_end": 360}
        }

    def load_radar_data(self) -> List[TechRadarEntry]:
# ... [Code continues for 351 total lines]
