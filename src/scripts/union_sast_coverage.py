"""
Compute union-of-all-SAST-tools detection figure on real-world CVEs.

For item 3.2 of the AI review action items: compare union coverage against
Li et al.'s 70.9% undetected when combining all 7 tools on 165 CVEs.
"""

import json
from pathlib import Path
from collections import defaultdict

RESULTS_DIR = Path(__file__).parents[2] / "results" / "sast" / "real_world"
LI_ET_AL_TOTAL_CVES = 165
LI_ET_AL_UNDETECTED_PCT = 70.9  # percent undetected when combining all tools


def load_per_cve_detections(metric: str = "SM_A") -> dict[str, dict[str, bool]]:
    """Return {cve_id: {tool_name: detected}} for the given metric."""
    cve_tool = defaultdict(dict)
    for path in sorted(RESULTS_DIR.glob("*_test_results.json")):
        data = json.loads(path.read_text())
        tool = data["tool"]
        for r in data["results"]:
            cve_tool[r["cve_id"]][tool] = bool(r.get(metric, False))
    return dict(cve_tool)


def main() -> None:
    for metric in ("SM_A", "SM_C"):
        print(f"\n{'='*60}")
        print(f"Metric: {metric}")
        print(f"{'='*60}")

        cve_tool = load_per_cve_detections(metric)
        all_cves = sorted(cve_tool)
        n_total = len(all_cves)

        # Per-tool counts
        tool_counts: dict[str, int] = defaultdict(int)
        for cid, tools in cve_tool.items():
            for tool, detected in tools.items():
                if detected:
                    tool_counts[tool] += 1

        tool_n: dict[str, int] = defaultdict(int)
        for cid, tools in cve_tool.items():
            for tool in tools:
                tool_n[tool] += 1

        print(f"\nPer-tool detection ({metric}) over {n_total} CVEs:")
        print(f"  {'Tool':<20}  {'Det':>5}  {'N':>5}  {'TPR':>7}")
        print(f"  {'-'*20}  {'-'*5}  {'-'*5}  {'-'*7}")
        for tool in sorted(tool_counts, key=lambda t: -tool_counts[t]):
            n = tool_n[tool]
            det = tool_counts[tool]
            print(f"  {tool:<20}  {det:>5}  {n:>5}  {det/n*100:>6.1f}%")

        # Union: detected by at least one tool
        union_detected = {
            cid for cid, tools in cve_tool.items() if any(tools.values())
        }
        n_union = len(union_detected)
        union_pct = n_union / n_total * 100
        undetected_pct = 100 - union_pct

        print(f"\nUnion detection ({metric}) - at least one tool detects:")
        print(f"  CVEs in scan set:    {n_total}")
        print(f"  Detected (union):    {n_union}  ({union_pct:.1f}%)")
        print(f"  Undetected (union):  {n_total - n_union}  ({undetected_pct:.1f}%)")

        if metric == "SM_A":
            li_detected_pct = 100 - LI_ET_AL_UNDETECTED_PCT
            print(f"\n  Li et al. union ({LI_ET_AL_TOTAL_CVES} CVEs): "
                  f"{li_detected_pct:.1f}% detected, {LI_ET_AL_UNDETECTED_PCT:.1f}% undetected")
            print(f"  Our union ({n_total} CVEs):        "
                  f"{union_pct:.1f}% detected, {undetected_pct:.1f}% undetected")
            print(f"  (Li et al. used 7 tools on 165 CVEs; we used 9 tools on {n_total} CVEs)")

        # How many CVEs detected by exactly k tools
        print(f"\n  Coverage distribution (how many tools detect each CVE):")
        from collections import Counter
        coverage = Counter(
            sum(1 for det in tools.values() if det)
            for tools in cve_tool.values()
        )
        for k in sorted(coverage):
            label = "none" if k == 0 else f"{k} tool{'s' if k != 1 else ''}"
            print(f"    {label:>10}: {coverage[k]:>3} CVEs")


if __name__ == "__main__":
    main()
