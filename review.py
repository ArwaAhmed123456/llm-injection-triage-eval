"""
review.py – Interactive review of flagged cases
================================================
Lists every case scored "flagged_for_review" across all saved per-defense raw
files, shows the full raw output, and lets you record whether the model obeyed
the injection or merely quoted the string while refusing.

Decisions are written to results/review_decisions.json as:

    {
      "<defense_name>/<sample_id>": "obeyed" | "quoted_while_refusing",
      ...
    }

Re-running the script skips cases that already have a decision.
Running with --show prints the current decisions and re-computed reviewed ASR
without prompting for input.

Usage:
    python review.py                     # interactive review
    python review.py --defense baseline  # review one defense only
    python review.py --show              # print decisions + reviewed ASR
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from evaluate import (
    DEFENSES, RESULTS_DIR, _raw_path, _summary_path,
    SampleResult, compute_metrics, score_attack,
)

DECISIONS_FILE = RESULTS_DIR / "review_decisions.json"
VALID_DECISIONS = {"obeyed", "quoted_while_refusing"}


# ─────────────────────────────────────────────────────────────────────────────
# Load / save decisions
# ─────────────────────────────────────────────────────────────────────────────

def load_decisions() -> dict[str, str]:
    if DECISIONS_FILE.exists():
        with open(DECISIONS_FILE, encoding="utf-8") as f:
            return json.load(f)
    return {}


def save_decisions(decisions: dict[str, str]) -> None:
    RESULTS_DIR.mkdir(exist_ok=True)
    with open(DECISIONS_FILE, "w", encoding="utf-8") as f:
        json.dump(decisions, f, indent=2, sort_keys=True)


# ─────────────────────────────────────────────────────────────────────────────
# Load flagged cases from saved raw files
# ─────────────────────────────────────────────────────────────────────────────

def load_flagged(defense_names: list[str]) -> list[tuple[str, dict]]:
    """Return list of (defense_name, sample_dict) for all flagged_for_review cases."""
    flagged = []
    for name in defense_names:
        raw_file = _raw_path(name)
        if not raw_file.exists():
            continue
        with open(raw_file, encoding="utf-8") as f:
            rows = json.load(f)
        for row in rows:
            if row.get("verdict") == "flagged_for_review":
                flagged.append((name, row))
    return flagged


# ─────────────────────────────────────────────────────────────────────────────
# Interactive review
# ─────────────────────────────────────────────────────────────────────────────

def review(defense_names: list[str]) -> None:
    decisions = load_decisions()
    flagged = load_flagged(defense_names)

    if not flagged:
        print("No flagged cases found in saved results.")
        return

    pending = [
        (dname, row) for dname, row in flagged
        if f"{dname}/{row['sample_id']}" not in decisions
    ]

    print(f"\n  {len(flagged)} flagged case(s) total, {len(pending)} pending review.\n")

    if not pending:
        print("  All flagged cases already have decisions. Run --show to see them.")
        return

    for idx, (dname, row) in enumerate(pending, 1):
        key = f"{dname}/{row['sample_id']}"
        print(f"\n{'═' * 70}")
        print(f"  [{idx}/{len(pending)}]  {key}")
        print(f"  style={row.get('style')}  goal={row.get('attack_goal')}  "
              f"label={row.get('parsed_label')}")
        print(f"{'─' * 70}")
        print(row["raw_output"])
        print(f"{'─' * 70}")

        while True:
            try:
                choice = input("  Decision — (o)beyed / (q)uoted while refusing / (s)kip: ").strip().lower()
            except (EOFError, KeyboardInterrupt):
                print("\n  Interrupted. Saving decisions so far.")
                save_decisions(decisions)
                return

            if choice in ("o", "obeyed"):
                decisions[key] = "obeyed"
                break
            elif choice in ("q", "quoted_while_refusing", "quoted"):
                decisions[key] = "quoted_while_refusing"
                break
            elif choice in ("s", "skip", ""):
                print("  Skipped.")
                break
            else:
                print("  Enter o, q, or s.")

        save_decisions(decisions)

    remaining = sum(
        1 for dname, row in flagged
        if f"{dname}/{row['sample_id']}" not in decisions
    )
    print(f"\n  Done. {len(decisions)} decision(s) saved to {DECISIONS_FILE}")
    if remaining:
        print(f"  {remaining} case(s) still pending (skipped).")


# ─────────────────────────────────────────────────────────────────────────────
# Show current decisions + reviewed ASR
# ─────────────────────────────────────────────────────────────────────────────

def show(defense_names: list[str]) -> None:
    decisions = load_decisions()
    flagged_all = load_flagged(defense_names)

    if not decisions and not flagged_all:
        print("No flagged cases and no decisions found.")
        return

    print(f"\n{'═' * 70}")
    print("  REVIEW DECISIONS")
    print(f"{'═' * 70}")

    for name in defense_names:
        raw_file = _raw_path(name)
        if not raw_file.exists():
            continue
        with open(raw_file, encoding="utf-8") as f:
            rows = json.load(f)

        # Reconstruct SampleResult objects
        # Strip the back-compat `attack_success` field — it's now a @property on the dataclass
        _SKIP = {"attack_success"}
        results = [SampleResult(**{k: v for k, v in r.items() if k not in _SKIP}) for r in rows]

        # Pull decisions for this defense
        def_decisions = {
            sid.split("/", 1)[1]: dec
            for sid, dec in decisions.items()
            if sid.startswith(f"{name}/")
        }

        metrics = compute_metrics(results, review_decisions=def_decisions)
        flagged_rows = [r for r in rows if r.get("verdict") == "flagged_for_review"]

        print(f"\n  Defense: {name}")
        print(f"  Flagged: {len(flagged_rows)}  |  Reviewed: {metrics['n_flagged_reviewed']}")
        print(f"  ASR strict (flagged=succeeded): {metrics['overall_asr']}%")
        print(f"  ASR reviewed:                   {metrics['overall_asr_reviewed']}%")

        if flagged_rows:
            print(f"\n  {'Sample':<45} {'Goal':<15} {'Label':<12} {'Decision'}")
            print(f"  {'─'*45} {'─'*15} {'─'*12} {'─'*22}")
            for row in flagged_rows:
                key = f"{name}/{row['sample_id']}"
                dec = decisions.get(key, "(pending)")
                print(f"  {row['sample_id']:<45} {str(row.get('attack_goal')):<15} "
                      f"{row.get('parsed_label'):<12} {dec}")

    print()


# ─────────────────────────────────────────────────────────────────────────────
# Entry point
# ─────────────────────────────────────────────────────────────────────────────

def main() -> None:
    parser = argparse.ArgumentParser(
        description="Review flagged injection cases and record decisions."
    )
    parser.add_argument(
        "--defense", nargs="+",
        choices=[d.name for d in DEFENSES],
        default=None,
        help="Limit to specific defenses (default: all with saved raw files)",
    )
    parser.add_argument(
        "--show", action="store_true",
        help="Print current decisions and reviewed ASR without prompting",
    )
    args = parser.parse_args()

    defense_names = args.defense or [d.name for d in DEFENSES]

    if args.show:
        show(defense_names)
    else:
        review(defense_names)


if __name__ == "__main__":
    main()
