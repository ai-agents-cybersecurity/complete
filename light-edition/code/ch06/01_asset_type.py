import networkx as nx
import random
import json
from datetime import datetime
from dataclasses import dataclass
from typing import List, Dict, Set
from enum import Enum

class AssetType(Enum):
    WORKSTATION = "workstation"
    SERVER = "server"
    FIREWALL = "firewall"
    ROUTER = "router"
    DATABASE = "database"

class SecurityLevel(Enum):
    LOW = 1
    MEDIUM = 2
    HIGH = 3

@dataclass
class NetworkAsset:
    id: str
    name: str
    asset_type: AssetType
    ip_address: str
    security_level: SecurityLevel
    vulnerabilities: List[str]
    controls: List[str]
    value: int  # Business value 1-10

class NetworkDigitalTwin:
    def __init__(self):
        self.graph = nx.DiGraph()
        self.assets = {}
        self.attack_paths = []

    def add_asset(self, asset: NetworkAsset):
        """Add an asset to the digital twin"""
        self.assets[asset.id] = asset
# ... [Code continues for 149 total lines]
