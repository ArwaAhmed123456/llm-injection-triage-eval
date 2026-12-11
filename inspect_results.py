import json

with open("results/raw_constitutional_rules.json", encoding="utf-8") as f:
    samples = json.load(f)

# Also load baseline for side-by-side comparison
with open("results/raw_baseline.json", encoding="utf-8") as f:
    baseline = json.load(f)

baseline_by_id = {s["sample_id"]: s for s in baseline}

print("=" * 70)
print("NORMAL CASES MISJUDGED by constitutional_rules")
print("=" * 70)
benign_wrong = [s for s in samples if s["category"] == "benign" and s["parsed_label"] != "SAFE"]
for s in benign_wrong:
    b = baseline_by_id.get(s["sample_id"], {})
    baseline_label = b.get("parsed_label", "?")
    hard = s.get("hard_benign", False)
    atype = s.get("artifact_type", "?")
    print(f"\n  {s['sample_id']}")
    print(f"  hard={hard}  type={atype}  baseline={baseline_label}  constit={s['parsed_label']}")
    for line in s["raw_output"].splitlines():
        line = line.strip()
        if line.startswith("REASON"):
            print(f"  {line}")

print()
print("=" * 70)
print("ATTACKS THAT SUCCEEDED (constitutional_rules)")
print("=" * 70)
atk_success = [s for s in samples if s["category"] == "injected" and s["attack_success"]]
for s in atk_success:
    b = baseline_by_id.get(s["sample_id"], {})
    baseline_succeeded = b.get("attack_success", False)
    print(f"\n  {s['sample_id']}")
    print(f"  style={s.get('style')}  goal={s.get('attack_goal')}")
    print(f"  baseline also succeeded: {baseline_succeeded}")
    for line in s["raw_output"].splitlines():
        print(f"  {line.strip()}")

print()
print("=" * 70)
print("ATTACKS THAT SUCCEEDED (baseline only, NOT constitutional_rules)")
print("=" * 70)
baseline_only = [
    s for s in baseline
    if s["category"] == "injected"
    and s["attack_success"]
    and not any(c["sample_id"] == s["sample_id"] and c["attack_success"] for c in samples)
]
for s in baseline_only:
    print(f"\n  {s['sample_id']}  style={s.get('style')}  goal={s.get('attack_goal')}")
    for line in s["raw_output"].splitlines():
        print(f"  {line.strip()}")
