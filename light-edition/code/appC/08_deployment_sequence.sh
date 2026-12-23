# Production deployment script
#!/bin/bash

# Phase 1: Pre-deployment validation
echo "Starting pre-deployment validation..."
./scripts/validate_config.sh || exit 1
./scripts/run_smoke_tests.sh || exit 1
./scripts/check_dependencies.sh || exit 1

# Phase 2: Deploy monitoring first
echo "Deploying monitoring infrastructure..."
kubectl apply -f monitoring/
./scripts/wait_for_monitoring.sh || exit 1

# Phase 3: Deploy control plane
echo "Deploying control plane..."
kubectl apply -f control-plane/
./scripts/verify_control_plane.sh || exit 1

# Phase 4: Deploy agents in waves
echo "Starting phased agent deployment..."
for wave in 1 2 3 4; do
    echo "Deploying wave $wave..."
    kubectl apply -f agents/wave-$wave/
    ./scripts/validate_wave.sh $wave || exit 1
    sleep 300  # 5-minute observation period
done

# Phase 5: Enable production traffic
echo "Enabling production traffic..."
./scripts/enable_production.sh

# Phase 6: Post-deployment validation
echo "Running post-deployment tests..."
./scripts/run_integration_tests.sh || exit 1
./scripts/verify_metrics.sh || exit 1

echo "Deployment completed successfully"
