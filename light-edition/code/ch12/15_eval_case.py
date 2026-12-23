import json, glob, difflib
from jsonschema import validate

with open("schema.json") as f: SCHEMA = json.load(f)

def eval_case(path):
    data = json.load(open(path))
    result = agent_summarize(data["input"])  # implement
    validate(instance=result, schema=SCHEMA)
    score = 0
    total = 0
    for k,v in data["expected"].items():
        total += 1
        if result.get(k) == v:
            score += 1
    return score, total, result

scores = []
for p in glob.glob("tests/*.json"):
    s,t,_ = eval_case(p)
    scores.append((s,t,p))
print(f"Accuracy: {sum(s for s,_,_ in scores)/sum(t for _,t,_ in scores):.2%}")
