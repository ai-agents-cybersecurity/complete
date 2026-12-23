# AWS Lambda Deployment
sam init --runtime python3.11 --name security-agent-lambda
sam build
sam deploy --guided --parameter-overrides \
    "MemorySize=2048 Timeout=300 ReservedConcurrentExecutions=10"

# Azure Functions Deployment
func init security-agent --python
func new --name SecurityAgent --template "HTTP trigger"
func azure functionapp publish security-agent-prod \
    --build remote --python

# Google Cloud Run Deployment
gcloud run deploy security-agent \
    --source . \
    --platform managed \
    --region us-central1 \
    --memory 2Gi \
    --cpu 2 \
    --timeout 300 \
    --max-instances 10 \
    --min-instances 1

# Kubernetes Deployment
kubectl apply -f k8s/namespace.yaml
kubectl apply -f k8s/configmap.yaml
kubectl apply -f k8s/secret.yaml
kubectl apply -f k8s/deployment.yaml
kubectl apply -f k8s/service.yaml
kubectl apply -f k8s/ingress.yaml
kubectl apply -f k8s/horizontalpodautoscaler.yaml
