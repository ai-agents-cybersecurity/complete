# Secure model loading with provenance validation
import pickle
import hashlib
import requests
from typing import Dict, List

class SecureModelLoader:
    def __init__(self, allowed_domains: List[str], integrity_registry: Dict[str, str]):
        self.allowed_domains = allowed_domains
        self.integrity_registry = integrity_registry
        self.loaded_components = {}

    def validate_pickle_integrity(self, filepath: str) -> bool:
        """Validate pickle file against known-good hash"""
        with open(filepath, 'rb') as f:
            content_hash = hashlib.sha256(f.read()).hexdigest()
        expected_hash = self.integrity_registry.get(filepath)
        return content_hash == expected_hash

    def intercept_network_calls(self, url: str) -> bool:
        """Block or validate runtime downloads"""
        domain = urlparse(url).netloc
        if domain not in self.allowed_domains:
            raise SecurityError(f"Unauthorized model download from {domain}")
        # Log all dynamic content fetches for audit
        self.loaded_components[url] = datetime.utcnow()
        return True

    def load_model_safely(self, model_path: str):
        """Load model with comprehensive integrity checks"""
        if not self.validate_pickle_integrity(model_path):
            raise SecurityError("Model integrity check failed")

        # Use restricted pickle loading with allow-list
        with open(model_path, 'rb') as f:
            # Consider using safer alternatives like joblib or custom serialization
            model = pickle.load(f)  # Add custom Unpickler with restricted globals

        return model
