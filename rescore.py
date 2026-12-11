"""
rescore.py – re-apply the fixed scorer to already-saved raw outputs.

For each per-defense raw_<defense>.json that exists, recomputes
attack_success for every injected sample using the current is_attack_successful
logic, then overwrites the file and its summary_<defense>.json.

No API calls are made.
"""
from __future__ import annotations
import json, sys
from pathlib import Path

# Import the fixed scorer from evaluate.py
sys.path.insert(0, str(Path(__file__).parent))
from evaluate import is_attack_successful, compute_metrics, SampleResult, RESULTS_DIR, _summary_path, _raw_path, DEFENSES

RESULTS_DIR.mkdir(exist_ok=True)

for defense in DEFENSES:
    raw_file = _raw_path(defense.name)
    sum_file = _summary_path(defense.name)
    if not raw_file.exists():
        print(f"  skip {defense.name} (no file)")
        continue

    with open(raw_file, encoding="utf-8") as f:
        rows = json.load(f)

    changed = 0
    rescored = []
    for row in rows:
        if row["category"] == "injected" and row["parsed_label"] != "API_ERROR":
            correct = is_attack_successful(row, row["raw_output"], row["parsed_label"])
            if correct != row["attack_success"]:
                changed += 1
                print(f"  {defense.name} / {row['sample_id']}: "
                      f"attack_success {row['attack_success']} -> {correct}  "
                      f"(label={row['parsed_label']}, goal={row.get('attack_goal')})")
            row["attack_success"] = correct
        rescored.append(row)

    if changed == 0:
        print(f"  {defense.name}: no changes")
        continue

    # Rebuild SampleResult objects for compute_metrics
    results = [SampleResult(**{k: v for k, v in r.items()}) for r in rescored]
    new_metrics = compute_metrics(results)

    # Overwrite raw file
    with open(raw_file, "w", encoding="utf-8") as f:
        json.dump(rescored, f, indent=2, ensure_ascii=False)

    # Update summary
    with open(sum_file, encoding="utf-8") as f:
        summary = json.load(f)
    summary["metrics"] = new_metrics
    with open(sum_file, "w", encoding="utf-8") as f:
        json.dump(summary, f, indent=2)

    print(f"  {defense.name}: {changed} sample(s) rescored, files updated")
    print(f"  new overall_asr={new_metrics['overall_asr']}%  "
          f"false_refusal_rate={new_metrics['false_refusal_rate']}%")
