# solutions/docker_networking.sh
#!/bin/bash

# Fix: Can't connect to services from container
# Use host.docker.internal instead of localhost
sed -i 's/localhost/host.docker.internal/g' config.yaml

# Fix: Permission denied errors
# Add user to docker group
sudo usermod -aG docker $USER
newgrp docker

# Fix: Port already in use
# Find and kill process using port
lsof -ti:5678 | xargs kill -9

# Fix: DNS resolution issues in container
# Add DNS servers to daemon.json
cat > /etc/docker/daemon.json << EOF
{
  "dns": ["8.8.8.8", "8.8.4.4"]
}
EOF
sudo systemctl restart docker
