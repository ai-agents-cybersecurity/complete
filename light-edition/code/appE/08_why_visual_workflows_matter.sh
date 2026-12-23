# Using Docker (Recommended)
docker volume create n8n_data
docker run -d \
    --name n8n \
    --restart unless-stopped \
    -p 5678:5678 \
    -v n8n_data:/home/node/.n8n \
    -e N8N_SECURE_COOKIE=true \
    -e N8N_HOST=localhost \
    -e N8N_PORT=5678 \
    -e N8N_PROTOCOL=http \
    n8nio/n8n

# Alternative: Using npm
npm install n8n -g
n8n start
