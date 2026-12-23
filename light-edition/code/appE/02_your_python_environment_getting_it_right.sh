# Create a dedicated environment for AI agents
python3.11 -m venv ~/.venvs/ai_agents
source ~/.venvs/ai_agents/bin/activate  # Linux/macOS
# Or on Windows: ~/.venvs/ai_agents/Scripts/activate

# Upgrade core tools immediately
pip install --upgrade pip setuptools wheel

# Install development tools
pip install black isort mypy pre-commit pytest
