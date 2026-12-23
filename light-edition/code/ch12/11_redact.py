# pip install presidio-analyzer presidio-anonymizer
from presidio_analyzer import AnalyzerEngine
from presidio_anonymizer import AnonymizerEngine

analyzer = AnalyzerEngine()
anonymizer = AnonymizerEngine()

def redact(text):
    results = analyzer.analyze(text=text, language="en")
    anonymized = anonymizer.anonymize(
        text=text,
        analyzer_results=results,
        anonymizers_config={"DEFAULT": {"type": "replace", "new_value": "<REDACTED>"}}
    )
    return anonymized.text

alert_text = json.dumps({"user":"alice@example.com","ip":"203.0.113.5","comment":"Card 4111-1111-1111-1111"})
print(redact(alert_text))
