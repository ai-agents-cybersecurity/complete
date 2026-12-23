# Create a test file with intentional issues
cat > test_security.py << 'EOF'
import os
import subprocess

# Intentional security issues for testing
password = "hardcoded_password"  # Bandit will catch this
subprocess.call("echo " + user_input, shell=True)  # Command injection
eval(user_input)  # Code injection vulnerability
EOF

# Run security scans
bandit test_security.py  # Will find all three issues
safety check  # Checks dependencies
semgrep --config=auto test_security.py  # Pattern matching

# Clean up
rm test_security.py
