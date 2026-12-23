<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>AI Model Health Dashboard</title>
    <script src="https://cdn.plot.ly/plotly-latest.min.js"></script>
    <style>
        body { font-family: Arial, sans-serif; margin: 20px; background: #f5f5f5; }
        .dashboard { display: grid; grid-template-columns: 1fr 1fr 1fr; gap: 20px; }
        .metric-card { background: white; padding: 20px; border-radius: 8px; box-shadow: 0 2px 4px rgba(0,0,0,0.1); }
        .health-score { font-size: 48px; font-weight: bold; text-align: center; }
        .status-good { color: #28a745; }
        .status-warning { color: #ffc107; }
        .status-critical { color: #dc3545; }
        .alert { background: #fff3cd; border: 1px solid #ffeaa7; padding: 10px; margin: 10px 0; border-radius: 4px; }
        .chart { width: 100%; height: 300px; }
    </style>
</head>
<body>
    <h1>🚗 AI Model Health Dashboard</h1>
    <div id="loading">Loading dashboard data...</div>

    <div id="dashboard-content" style="display: none;">
        <div class="dashboard">
            <div class="metric-card">
                <h3>Overall Health Score</h3>
                <div id="health-score" class="health-score">--</div>
                <p id="health-status">Calculating...</p>
            </div>

            <div class="metric-card">
                <h3>Response Time</h3>
                <div id="response-time">-- ms</div>
                <div id="response-chart" class="chart"></div>
            </div>

            <div class="metric-card">
                <h3>Model Accuracy</h3>
                <div id="accuracy">--%</div>
                <div id="accuracy-chart" class="chart"></div>
            </div>

            <div class="metric-card">
                <h3>Drift Detection</h3>
                <div id="drift-score">--</div>
                <div id="drift-chart" class="chart"></div>
            </div>

            <div class="metric-card">
                <h3>Error Rate</h3>
                <div id="error-rate">--%</div>
                <div id="error-chart" class="chart"></div>
            </div>

            <div class="metric-card">
                <h3>Active Alerts</h3>
                <div id="alert-count">--</div>
                <div id="alerts-list"></div>
            </div>
        </div>
    </div>

    <script>
        function updateDashboard() {
            fetch('/api/health/fraud_detector_v1')
                .then(response => response.json())
                .then(data => {
                    // Update health score
                    const healthScore = Math.round(data.health_score);
                    document.getElementById('health-score').textContent = healthScore + '%';

                    const healthStatus = document.getElementById('health-status');
                    const healthScoreElement = document.getElementById('health-score');

                    if (healthScore >= 80) {
                        healthStatus.textContent = 'Excellent - All systems running smoothly';
                        healthScoreElement.className = 'health-score status-good';
                    } else if (healthScore >= 60) {
                        healthStatus.textContent = 'Warning - Some issues detected';
                        healthScoreElement.className = 'health-score status-warning';
                    } else {
                        healthStatus.textContent = 'Critical - Immediate attention needed';
                        healthScoreElement.className = 'health-score status-critical';
                    }

                    // Update current metrics
                    document.getElementById('response-time').textContent = 
                        Math.round(data.current_metrics.response_time_ms) + ' ms';
                    document.getElementById('accuracy').textContent = 
                        Math.round(data.current_metrics.accuracy_score * 100) + '%';
                    document.getElementById('drift-score').textContent = 
                        data.current_metrics.drift_score.toFixed(3);
                    document.getElementById('error-rate').textContent = 
                        data.current_metrics.error_rate_percent.toFixed(1) + '%';

                    // Update alert count
                    document.getElementById('alert-count').textContent = data.alert_count + ' alerts';

                    // Create trend charts
                    createTrendChart('response-chart', 'Response Time (ms)', data.trends.response_time, data.trends.timestamps);
                    createTrendChart('accuracy-chart', 'Accuracy Score', data.trends.accuracy, data.trends.timestamps);
                    createTrendChart('drift-chart', 'Drift Score', data.trends.drift, data.trends.timestamps);
                    createTrendChart('error-chart', 'Error Rate %', data.trends.error_rate, data.trends.timestamps);

                    // Show active alerts
                    const alertsList = document.getElementById('alerts-list');
                    alertsList.innerHTML = '';
                    data.active_alerts.forEach(alert => {
                        const alertDiv = document.createElement('div');
                        alertDiv.className = 'alert';
                        alertDiv.innerHTML = `<strong>${alert.alert_type}</strong><br>
                                            ${alert.metric_name}: ${alert.current_value.toFixed(2)}`;
                        alertsList.appendChild(alertDiv);
                    });

                    document.getElementById('loading').style.display = 'none';
                    document.getElementById('dashboard-content').style.display = 'block';
                })
                .catch(error => {
                    document.getElementById('loading').textContent = 'Error loading dashboard: ' + error;
                });
        }

        function createTrendChart(elementId, title, data, timestamps) {
            const trace = {
                x: timestamps.map(t => new Date(t)),
                y: data,
                type: 'scatter',
                mode: 'lines',
                line: {color: '#007bff', width: 2}
            };

            const layout = {
                title: title,
                margin: {t: 30, r: 30, b: 30, l: 50},
                xaxis: {showgrid: false},
                yaxis: {showgrid: true}
            };

            Plotly.newPlot(elementId, [trace], layout, {displayModeBar: false});
        }

        // Update dashboard every 30 seconds
        updateDashboard();
        setInterval(updateDashboard, 30000);
    </script>
</body>
</html>
