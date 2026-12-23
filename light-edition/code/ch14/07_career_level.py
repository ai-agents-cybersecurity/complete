# career_roadmap.py - AI Security Career Development Framework
import json
from datetime import datetime, timedelta
from typing import Dict, List, Optional
from dataclasses import dataclass, field
from enum import Enum

class CareerLevel(Enum):
    ENTRY = "entry"
    MID = "mid_level" 
    SENIOR = "senior"
    STAFF = "staff"
    PRINCIPAL = "principal"

class SkillCategory(Enum):
    TECHNICAL = "technical"
    LEADERSHIP = "leadership"
    DOMAIN = "domain"
    EMERGING = "emerging"

@dataclass  
class Skill:
    name: str
    category: SkillCategory
    importance_score: int  # 1-10
    time_to_competence_months: int
    learning_resources: List[str]
    certification_paths: List[str]

@dataclass
class CareerPath:
    title: str
    level: CareerLevel
    salary_range_usd: tuple  # (min, max)
    required_skills: List[str]
    preferred_skills: List[str]
    growth_outlook: str  # "High", "Medium", "Declining"
    ai_transformation_impact: str
    next_steps: List[str]

# ... [Code continues for 293 total lines]
