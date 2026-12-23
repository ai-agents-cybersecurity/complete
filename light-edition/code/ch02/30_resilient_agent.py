class ResilientAgent:
    def __init__(self):
        self.max_retries = 3
        self.backoff_factor = 2
        self.circuit_breaker = CircuitBreaker(failure_threshold=5)

    async def execute_with_resilience(self, action):
        for attempt in range(self.max_retries):
            try:
                return await self.circuit_breaker.call(
                    self.execute_action, action
                )

            except CircuitBreakerError:
                # Circuit breaker is open - fail fast
                raise

            except RetryableError as e:
                if attempt < self.max_retries - 1:
                    wait_time = self.backoff_factor ** attempt
                    await asyncio.sleep(wait_time)
                    continue
                else:
                    # Max retries exceeded
                    await self.handle_permanent_failure(action, e)
                    raise
