# Example: Generating synthetic security events
from faker import Faker
import numpy as np

class SecurityEventGenerator:
    def __init__(self):
        self.faker = Faker()
        self.attack_patterns = {
            'brute_force': self._gen_brute_force,
            'data_exfil': self._gen_exfiltration,
            'lateral_movement': self._gen_lateral
        }

    def generate_events(self, attack_type, count=1000):
        """Generate synthetic security events"""
        return [self.attack_patterns[attack_type]() 
                for _ in range(count)]

    def _gen_brute_force(self):
        return {
            'timestamp': self.faker.date_time_this_month(),
            'src_ip': self.faker.ipv4(),
            'dst_ip': '10.0.0.1',  # Target server
            'attempts': np.random.poisson(50),
            'success': np.random.random() < 0.05
        }
