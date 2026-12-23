# Dockerfile
# Stage 1: Builder
FROM python:3.11-slim as builder

WORKDIR /app
COPY requirements.txt .
RUN pip install --user --no-cache-dir -r requirements.txt

# Stage 2: Runtime
FROM python:3.11-slim

# Security: Create non-root user
RUN useradd --create-home --shell /bin/bash agent && \
    mkdir -p /home/agent/app && \
    chown -R agent:agent /home/agent

# Copy Python packages from builder
COPY --from=builder --chown=agent:agent /root/.local /home/agent/.local

# Set up application
USER agent
WORKDIR /home/agent/app
COPY --chown=agent:agent src/ ./src/
COPY --chown=agent:agent configs/ ./configs/

# Security: Read-only root filesystem
RUN chmod -R 555 /home/agent/app

# Environment variables
ENV PATH=/home/agent/.local/bin:$PATH \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1

# Health check
HEALTHCHECK --interval=30s --timeout=10s --start-period=5s --retries=3 \
    CMD python -c "import requests; requests.get('http://localhost:8080/health')"

# Non-root port
EXPOSE 8080

# Run application
CMD ["python", "src/main.py"]
