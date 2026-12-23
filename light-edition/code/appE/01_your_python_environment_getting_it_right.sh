# macOS Installation (with Homebrew)
brew install python@3.11 pyenv virtualenv

# Linux Installation (Ubuntu/Debian)
sudo apt update && sudo apt install -y \
    python3.11 python3.11-venv python3.11-dev \
    build-essential libssl-dev libffi-dev

# Windows Installation (with Chocolatey)
choco install python311 virtualenv

# Verify installation
python3.11 --version  # Should show 3.11.x
