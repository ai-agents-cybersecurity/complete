# Security Testing Tools Installation
docker pull owasp/zap2docker-stable
docker pull metasploitframework/metasploit-framework
docker pull remnux/metasploit

# MITRE Caldera for Adversary Emulation
git clone https://github.com/mitre/caldera.git
cd caldera
pip install -r requirements.txt
python server.py --insecure  # For testing only!

# Atomic Red Team for Testing
git clone https://github.com/redcanaryco/atomic-red-team.git
cd atomic-red-team
# Install Invoke-AtomicRedTeam for testing
