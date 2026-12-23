# solutions/rate_limiting.py
from tenacity import retry, stop_after_attempt, wait_exponential
import time

class RateLimitedAgent:
    def __init__(self):
        self.last_call_time = 0
        self.min_interval = 1.0  # Minimum seconds between calls

    @retry(
        stop=stop_after_attempt(3),
        wait=wait_exponential(multiplier=1, min=4, max=60)
    )
    def call_api_with_retry(self, prompt: str):
        """API call with exponential backoff"""
        # Enforce minimum interval
        elapsed = time.time() - self.last_call_time
        if elapsed < self.min_interval:
            time.sleep(self.min_interval - elapsed)

        try:
            response = self.make_api_call(prompt)
            self.last_call_time = time.time()
            return response
        except RateLimitError as e:
            print(f"Rate limited, waiting {e.retry_after} seconds")
            raise  # Let tenacity handle retry
