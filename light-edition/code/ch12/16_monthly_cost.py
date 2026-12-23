PRICES = {"gpt-4o-mini":{"input":0.15,"output":0.60}}  # $ per 1M tokens (example; verify)
TOKENS = {
  "enrichment":{"in":2_000,"out":500},
  "report":{"in":8_000,"out":2_000}
}

def monthly_cost(alerts_day, p_high=0.3):
    high = alerts_day*p_high
    med = alerts_day - high
    tasks = (high*1.0 + med*0.5)  # enrichment per alert; reports for 50% of med
    in_tokens = tasks*TOKENS["enrichment"]["in"] + med*0.5*TOKENS["report"]["in"]
    out_tokens = tasks*TOKENS["enrichment"]["out"] + med*0.5*TOKENS["report"]["out"]
    cost = (in_tokens/1e6)*PRICES["gpt-4o-mini"]["input"] + (out_tokens/1e6)*PRICES["gpt-4o-mini"]["output"]
    return round(cost*30, 2)

print("Est. monthly $:", monthly_cost(alerts_day=500))
