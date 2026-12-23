# solutions/memory_management.py
import gc
import tracemalloc
import psutil
import os

class MemoryManagedAgent:
    def __init__(self, max_memory_mb=2048):
        self.max_memory_mb = max_memory_mb
        self.process = psutil.Process(os.getpid())
        tracemalloc.start()

    def check_memory(self):
        """Monitor and manage memory usage"""
        memory_info = self.process.memory_info()
        memory_mb = memory_info.rss / 1024 / 1024

        if memory_mb > self.max_memory_mb:
            print(f"Memory limit exceeded: {memory_mb:.1f}MB")
            self.cleanup_memory()

            # Force garbage collection
            gc.collect()

            # If still over limit, raise alert
            if self.process.memory_info().rss / 1024 / 1024 > self.max_memory_mb:
                raise MemoryError("Memory limit exceeded after cleanup")

        return memory_mb

    def cleanup_memory(self):
        """Clean up memory-intensive resources"""
        # Clear caches
        if hasattr(self, 'cache'):
            self.cache.clear()

        # Truncate history
        if hasattr(self, 'history'):
            self.history = self.history[-100:]  # Keep only last 100 entries

        # Clear temporary data
        if hasattr(self, 'temp_data'):
            self.temp_data = None
