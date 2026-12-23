class ThreatIntelligenceAgent:
    def enrich_threat_context(self, indicators):
        # Gather intelligence from multiple sources
        external_intel = self.query_threat_feeds(indicators)
        historical_context = self.analyze_historical_incidents(indicators)
        campaign_analysis = self.detect_campaign_patterns(indicators)

        # Synthesize comprehensive threat picture
        return self.generate_threat_assessment(
            external_intel, historical_context, campaign_analysis
        )
