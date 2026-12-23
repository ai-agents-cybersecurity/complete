class DigitalTwinROI:
    def __init__(self, organization_name: str):
        self.organization = organization_name
        self.scenarios = []

    def add_risk_scenario(self, scenario_name: str, probability: float, 
                         impact: float, mitigation_cost: float):
        """Add a risk scenario that the digital twin could help prevent"""
        self.scenarios.append({
            'name': scenario_name,
            'probability': probability,  # 0.0 to 1.0
            'impact': impact,            # Dollar amount
            'mitigation_cost': mitigation_cost,
            'expected_loss': probability * impact
        })

    def calculate_twin_costs(self, platform_cost: float, implementation_hours: int,
                           hourly_rate: float, annual_maintenance: float, years: int):
        """Calculate total cost of digital twin over specified period"""
        implementation_cost = implementation_hours * hourly_rate
        maintenance_cost = annual_maintenance * years
        return {
            'platform': platform_cost,
            'implementation': implementation_cost,
            'maintenance': maintenance_cost,
            'total': platform_cost + implementation_cost + maintenance_cost
        }

    def calculate_roi(self, twin_costs: dict, risk_reduction_factor: float = 0.8):
        """Calculate ROI assuming digital twin reduces risk by specified factor"""
        total_expected_loss = sum(s['expected_loss'] for s in self.scenarios)
        prevented_loss = total_expected_loss * risk_reduction_factor
        net_benefit = prevented_loss - twin_costs['total']
        roi_percentage = (net_benefit / twin_costs['total']) * 100

        return {
            'total_risk_exposure': total_expected_loss,
            'prevented_loss': prevented_loss,
            'twin_investment': twin_costs['total'],
            'net_benefit': net_benefit,
# ... [Code continues for 91 total lines]
