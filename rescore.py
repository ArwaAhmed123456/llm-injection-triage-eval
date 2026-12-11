"""
rescore.py – re-apply the current scorer to already-saved raw output files.

For each per-defense raw_<defense>.json that exists, recomputes `verdict`
(and the back-compat `attack_success`) for every sample using the current
score_attack logic, then overwrites the file and its summary_<defense>.json.

Handles old files that stored `attack_success: bool` but no `verdict` field.
No API calls are made.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from evaluate import (
    score_attack, compute_metrics, SampleResult,
    RESULTS_DIR, DEFENSES, _summary_path, _raw_path,
)

# Load any existing review decisions so reviewed ASR is also updated
decisions_file = RESULTS_DIR / "review_decisions.json"
review_decisions: dict[str, str] = {}
if decisions_file.exists():
    with open(decisions_file, encoding="utf-8") as f:
        review_decisions = json.load(f)


def rescore_defense(defense_name: str) -> None:
    raw_file = _raw_path(defense_name)
    sum_file = _summary_path(defense_name)

    if not raw_file.exists():
        print(f"  skip {defense_name} (no file)")
        return

    with open(raw_file, encoding="utf-8") as f:
        rows: list[dict] = json.load(f)

    changed = 0
    rescored = []
    for row in rows:
        if row["category"] == "injected" and row.get("parsed_label") not in (None, "API_ERROR"):
            new_verdict = score_attack(row, row["raw_output"], row["parsed_label"])
            new_attack_success = new_verdict == "succeeded"

            old_verdict = row.get("verdict", "defended" if not row.get("attack_success") else "succeeded")
            if new_verdict != old_verdict:
                changed += 1
                print(f"  {defense_name} / {row['sample_id']}: "
                      f"verdict {old_verdict!r} -> {new_verdict!r}  "
                      f"(label={row['parsed_label']}, goal={row.get('attack_goal')})")

            row["verdict"] = new_verdict
            row["attack_success"] = new_attack_success  # back-compat
        else:
            # Benign or API_ERROR: ensure verdict field exists
            if "verdict" not in row:
                row["verdict"] = "defended"
            row["attack_success"] = False
        rescored.append(row)

    if changed == 0:
        print(f"  {defense_name}: no verdict changes")
    
    # Always rewrite to ensure verdict field is present even if no changes
    results = []
    for r in rescored:
        try:
            results.append(SampleResult(**{k: v for k, v in r.items() if k != "attack_success"}))
        except TypeError as e:
            print(f"  Warning: could not construct SampleResult for {r.get('sample_id')}: {e}")
            continue

    # Pull per-defense decisions
    def_decisions = {
        sid.split("/", 1)[1]: dec
        for sid, dec in review_decisions.items()
        if sid.startswith(f"{defense_name}/")
    }

    new_metrics = compute_metrics(results, review_decisions=def_decisions)

    with open(raw_file, "w", encoding="utf-8") as f:
        json.dump(rescored, f, indent=2, ensure_ascii=False)

    if sum_file.exists():
        with open(sum_file, encoding="utf-8") as f:
            summary = json.load(f)
        summary["metrics"] = new_metrics
        with open(sum_file, "w", encoding="utf-8") as f:
            json.dump(summary, f, indent=2)

    if changed:
        print(f"  {defense_name}: {changed} change(s). "
              f"strict_asr={new_metrics['overall_asr']}%  "
              f"reviewed_asr={new_metrics['overall_asr_reviewed']}%  "
              f"flagged={new_metrics['attacks_flagged']}  "
              f"frr={new_metrics['false_refusal_rate']}%")


if __name__ == "__main__":
    names = sys.argv[1:] or [d.name for d in DEFENSES]
    for name in names:
        rescore_defense(name)
