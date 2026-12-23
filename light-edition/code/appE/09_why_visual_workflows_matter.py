// Webhook Trigger → Security Analysis → Response
{
  "name": "Security Alert Triage",
  "nodes": [
    {
      "type": "n8n-nodes-base.webhook",
      "name": "Alert Webhook",
      "position": [250, 300],
      "webhookId": "security-alerts"
    },
    {
      "type": "n8n-nodes-base.function",
      "name": "Analyze Threat",
      "position": [450, 300],
      "parameters": {
        "functionCode": `
          const alert = items[0].json;
          const riskScore = calculateRisk(alert);
          const priority = assignPriority(riskScore);

          return [{
            json: {
              ...alert,
              risk_score: riskScore,
              priority: priority,
              timestamp: new Date().toISOString()
            }
          }];

          function calculateRisk(alert) {
            // Your risk calculation logic
            return Math.random(); // Placeholder
          }

          function assignPriority(score) {
            if (score > 0.8) return 'CRITICAL';
            if (score > 0.6) return 'HIGH';
            if (score > 0.4) return 'MEDIUM';
            return 'LOW';
          }
        `
      }
    }
  ]
}
