# Static Analysis Suite
pip install \
    bandit \
    safety \
    semgrep \
    pylint \
    mypy

# Dynamic Testing
pip install \
    zaproxy \
    nuclei-python

# Vulnerability Management
pip install \
    trivy-python \
    cve-bin-tool \
    pip-audit

# Create Security Pre-commit Hooks
cat > .pre-commit-config.yaml << 'EOF'
repos:
  - repo: https://github.com/PyCQA/bandit
    rev: '1.7.5'
    hooks:
      - id: bandit
        args: ['-r', 'src/']

  - repo: https://github.com/Lucas-C/pre-commit-hooks-safety
    rev: v1.3.2
    hooks:
      - id: python-safety-dependencies-check

  - repo: https://github.com/psf/black
    rev: 23.12.0
    hooks:
      - id: black

  - repo: https://github.com/pycqa/isort
    rev: 5.13.0
    hooks:
      - id: isort
EOF

# Install pre-commit hooks
pre-commit install
