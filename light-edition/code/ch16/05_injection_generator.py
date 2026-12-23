# Pseudo-code for injection generator
class InjectionGenerator:
    def __init__(self, taxonomy):
        self.intents = taxonomy['intents']
        self.techniques = taxonomy['techniques']  
        self.evasions = taxonomy['evasions']
        self.utilities = taxonomy['utilities']

    def generate_payload(self, target_context, business_logic):
        intent = self.select_intent(target_context)
        technique = self.select_technique(intent)
        evasions = self.select_evasions(target_context.filters)
        utility = self.select_utility(business_logic)

        return self.compose_injection(intent, technique, evasions, utility)
