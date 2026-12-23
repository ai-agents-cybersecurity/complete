# Save as app.py
from flask import Flask, jsonify, request
import json

app = Flask(__name__)
agent = SmartSecurityAgent()

@app.route('/analyze', methods=['POST'])
def analyze_log():
    """API endpoint for log analysis"""
    log_entry = request.json.get('log_entry', '')
    result = agent.analyze_log_entry(log_entry)

    return jsonify({
        'status': 'success',
        'analysis': result,
        'threat_count': len(agent.alerts)
    })

@app.route('/report', methods=['GET'])
def get_report():
    """Get security report"""
    report = agent.generate_report()
    return jsonify({'report': report})

@app.route('/health', methods=['GET'])
def health_check():
    """Health check endpoint"""
    return jsonify({'status': 'healthy', 'agent': 'active'})

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000)
