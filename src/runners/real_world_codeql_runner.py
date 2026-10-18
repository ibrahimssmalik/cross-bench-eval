import argparse
import json
from pathlib import Path

from src.parsers import RealWorldCVEParser
from src.testers import CVETestResult, Finding
from src.testers.cache_mapper import CacheMapper
from src.testers.sast.custom_codeql_tester import CustomCodeQLTester

class CustomCodeQLRunner:
    """
    Thin runner that reuses the same CacheMapper / RealWorldCVEParser /
    BaseTester.test_cve() flow as sast_runner.py but targets a single
    CustomCodeQLTester configuration.
    """

    def __init__(self, project_head: Path):
        self.project_head = project_head
        dataset_path = project_head / "datasets" / "Real_world_vulnerability_dataset"
        self.parser = RealWorldCVEParser(str(dataset_path))
        self.cve_cwe_mapping = self._load_cve_mapping()

        cache_dir = project_head / "datasets" / "get_repos" / "compiled_jars_cache"
        repos_dir = project_head / "datasets" / "get_repos" / "repositories"
        ready_csv = project_head / "datasets" / "get_repos" / "ready_to_test.csv"
        self.cache_mapper = CacheMapper(cache_dir, repos_dir, ready_csv)

        self.baseline = self._load_baseline()

    #  Setup helpers
    def _load_cve_mapping(self) -> dict[str, str]:
        mapping_file = self.project_head / "datasets" / "Real_world_vulnerability_dataset" / "cve_to_class_official.json"
        if mapping_file.exists():
            with open(mapping_file) as f:
                mapping = json.load(f)
            print(f"Loaded {len(mapping)} CVE→CWE mappings")
            return mapping
        print("Warning: cve_to_class_official.json not found")
        return {}

    def _load_baseline(self) -> dict | None:
        path = self.project_head / "results" / "sast" / "real_world" / "codeql_test_results.json"
        if path.exists():
            with open(path) as f:
                data = json.load(f)
            n = len(data.get("results", []))
            print(f"Loaded baseline: {n} CVE results from {path.name}")
            return data
        print("Warning: baseline codeql_test_results.json not found")
        return None

    #  Resume helpers

    @staticmethod
    def _is_failed_result(d: dict) -> bool:
        vul_time = d.get("scan_time_vulnerable", 0)
        pat_time = d.get("scan_time_patched", 0)
        vul_count = d.get("findings_count_vulnerable", 0)
        pat_count = d.get("findings_count_patched", 0)
        any_det = d.get("SF_A", False) or d.get("SF_C", False) or d.get("SM_A", False) or d.get("SM_C", False)
        return vul_time < 0.5 and pat_time < 0.5 and vul_count == 0 and pat_count == 0 and not any_det

    @staticmethod
    def _dict_to_cve_test_result(d: dict) -> CVETestResult:
        def _f(f: dict) -> Finding:
            return Finding(
                file_path=f.get("file_path", ""),
                line_number=f.get("line_number", 0),
                end_line=f.get("end_line"),
                rule_id=f.get("rule_id", ""),
                cwe_id=f.get("cwe_id", ""),
                message=f.get("message", ""),
                severity=f.get("severity", ""),
            )
        return CVETestResult(
            cve_id=d.get("cve_id", ""),
            project_name=d.get("project_name", ""),
            detected_in_vulnerable=d.get("detected_in_vulnerable", False),
            detected_in_patched=d.get("detected_in_patched", False),
            SF_A=d.get("SF_A", False),
            SF_C=d.get("SF_C", False),
            SM_A=d.get("SM_A", False),
            SM_C=d.get("SM_C", False),
            vulnerable_findings=[_f(f) for f in d.get("vulnerable_findings", [])],
            patched_findings=[_f(f) for f in d.get("patched_findings", [])],
            expected_cwe=d.get("expected_cwe"),
            scan_time_vulnerable=d.get("scan_time_vulnerable", 0.0),
            scan_time_patched=d.get("scan_time_patched", 0.0),
        )

    def _load_cached_custom_results(self, output_file: Path) -> dict[str, dict]:
        """Return {cve_id: result_dict} for non-failed cached custom results."""
        if not output_file.exists():
            return {}
        try:
            with open(output_file) as f:
                data = json.load(f)
            good = {}
            for r in data.get("results", []):
                cve_id = r.get("cve_id")
                if cve_id and not self._is_failed_result(r):
                    good[cve_id] = r
            return good
        except (json.JSONDecodeError, Exception):
            return {}

    #  Core run
    def run(self, model_extensions_dir: Path | None = None, query_suite: str = "security-extended", cve_ids: list[str] | None = None ) -> dict:
        """
        Run CustomCodeQLTester on the selected CVEs with resume support.
        Returns the same dict shape as sast_runner's run_single_tool().
        """
        tester = CustomCodeQLTester(
            model_extensions_dir=model_extensions_dir,
            query_suite=query_suite,
        )

        # Parse all CVEs then filter to source-testable ones
        all_cves = self.parser.parse_all_cves(limit=None, verbose=False)
        testable_cves = [
            c for c in all_cves
            if self.cache_mapper.get_compiled_artifacts(c, verbose=False)["vulnerable"].has_repo
        ]

        # Optionally restrict to user-specified CVE IDs
        if cve_ids:
            id_set = set(cve_ids)
            testable_cves = [c for c in testable_cves if c.cve_id in id_set]
            missing = id_set - {c.cve_id for c in testable_cves}
            if missing:
                print(f"Warning: CVEs not found or not testable: {', '.join(sorted(missing))}")

        print(f"\nTestable CVEs: {len(testable_cves)}")

        # Resume: load prior custom results
        output_dir = self.project_head / "results" / "sast" / "real_world_custom"
        output_dir.mkdir(parents=True, exist_ok=True)
        output_file = output_dir / f"{query_suite}_codeql_test_results.json"
        cached_good = self._load_cached_custom_results(output_file)
        if cached_good:
            print(f"Resume: {len(cached_good)} cached custom results found")

        print(f"\nRunning Custom CodeQL on {len(testable_cves)} CVEs")
        print("=" * 40)

        results: list[CVETestResult] = []
        try:
            for idx, cve in enumerate(testable_cves, 1):
                if cve.cve_id in cached_good:
                    print(f"[{idx}/{len(testable_cves)}] {cve.cve_id} ({cve.project_name}) - Cached *")
                    results.append(self._dict_to_cve_test_result(cached_good[cve.cve_id]))
                    continue

                expected_cwe = self.cve_cwe_mapping.get(cve.cve_id)
                result = tester.test_cve(
                    cve,
                    self.cache_mapper,
                    expected_cwe=expected_cwe,
                    current=idx,
                    total=len(testable_cves),
                )
                results.append(result)
        except KeyboardInterrupt:
            print("\n\nInterrupted by user.")

        metrics = self._calculate_metrics(results)
        output = {
            "tool": "CustomCodeQL",
            "query_suite": query_suite,
            "has_model_extensions": model_extensions_dir is not None,
            "total_cves": len(testable_cves),
            "results": [self._result_to_dict(r) for r in results],
            "metrics": metrics,
        }

        # Save
        with open(output_file, "w") as f:
            json.dump(output, f, indent=2)
        print(f"\n✓ Saved custom results to {output_file}")

        return output

    #  Metrics

    @staticmethod
    def _calculate_metrics(results: list[CVETestResult]) -> dict:
        total = len(results)
        if total == 0:
            return {}

        avg_time = sum(r.scan_time_vulnerable for r in results) / total
        scenarios = {}
        for sc in ("SF_A", "SF_C", "SM_A", "SM_C"):
            detected = sum(1 for r in results if getattr(r, sc))
            fp = sum(1 for r in results if getattr(r, sc) and r.detected_in_patched)
            recall = (detected / total) * 100
            precision = ((detected - fp) / detected * 100) if detected > 0 else 0
            f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) > 0 else 0
            scenarios[sc] = {
                "detected": detected,
                "total": total,
                "rate": round(recall, 2),
                "false_positives": fp,
                "precision": round(precision, 2),
                "f1": round(f1, 2),
            }

        sm_c = scenarios["SM_C"]
        return {
            "CVE_R_percent": round((sm_c["detected"] / total) * 100, 2),
            "CVE_Rpatch_percent": round((sm_c["false_positives"] / max(sm_c["detected"], 1)) * 100, 2),
            "avg_scan_time_seconds": round(avg_time, 2),
            "scenarios": scenarios,
            "false_positives": sm_c["false_positives"],
            "total_detections": sm_c["detected"],
        }

    @staticmethod
    def _result_to_dict(r: CVETestResult) -> dict:
        def _fdict(f: Finding) -> dict:
            return {
                "file_path": f.file_path,
                "line_number": f.line_number,
                "end_line": f.end_line,
                "rule_id": f.rule_id,
                "cwe_id": f.cwe_id,
                "message": f.message,
                "severity": f.severity,
            }
        return {
            "cve_id": r.cve_id,
            "project_name": r.project_name,
            "expected_cwe": r.expected_cwe,
            "detected_in_vulnerable": r.detected_in_vulnerable,
            "detected_in_patched": r.detected_in_patched,
            "SF_A": r.SF_A,
            "SF_C": r.SF_C,
            "SM_A": r.SM_A,
            "SM_C": r.SM_C,
            "vulnerable_findings": [_fdict(f) for f in r.vulnerable_findings],
            "patched_findings": [_fdict(f) for f in r.patched_findings],
            "findings_count_vulnerable": len(r.vulnerable_findings),
            "findings_count_patched": len(r.patched_findings),
            "scan_time_vulnerable": r.scan_time_vulnerable,
            "scan_time_patched": r.scan_time_patched,
        }

    #  Baseline comparison

    def compare_with_baseline(self, custom_results: dict) -> dict:
        if not self.baseline:
            print("No baseline loaded - cannot compare.")
            return {}

        baseline_by_id = {r["cve_id"]: r for r in self.baseline.get("results", [])}
        custom_by_id = {r["cve_id"]: r for r in custom_results.get("results", [])}

        common_ids = sorted(set(baseline_by_id) & set(custom_by_id))

        per_cve = []
        for cve_id in common_ids:
            b = baseline_by_id[cve_id]
            c = custom_by_id[cve_id]

            b_patched = b.get("detected_in_patched", False)
            c_patched = c.get("detected_in_patched", False)
            b_sm_c = b.get("SM_C", False)
            c_sm_c = c.get("SM_C", False)

            if b_patched and not c_patched:
                status = "FP_FIXED"
            elif b_patched and c_patched:
                status = "FP_REMAINS"
            elif not b_patched and c_patched:
                status = "NEW_FP"
            else:
                status = "UNCHANGED"

            per_cve.append({
                "cve_id": cve_id,
                "project": b.get("project_name", ""),
                "status": status,
                "baseline_SM_C": b_sm_c,
                "custom_SM_C": c_sm_c,
                "baseline_patched": b_patched,
                "custom_patched": c_patched,
            })

        # Aggregate metrics
        baseline_metrics = self.baseline.get("metrics", {})
        custom_metrics = custom_results.get("metrics", {})

        def _sc(m, sc):
            return m.get("scenarios", {}).get(sc, {})

        agg = {}
        for sc in ("SF_A", "SF_C", "SM_A", "SM_C"):
            bs = _sc(baseline_metrics, sc)
            cs = _sc(custom_metrics, sc)
            agg[sc] = {
                "baseline_detected": bs.get("detected", 0),
                "custom_detected": cs.get("detected", 0),
                "baseline_fp": bs.get("false_positives", 0),
                "custom_fp": cs.get("false_positives", 0),
                "baseline_precision": bs.get("precision", 0),
                "custom_precision": cs.get("precision", 0),
                "baseline_recall": bs.get("rate", 0),
                "custom_recall": cs.get("rate", 0),
                "baseline_f1": bs.get("f1", 0),
                "custom_f1": cs.get("f1", 0),
            }

        return {
            "common_cves": len(common_ids),
            "per_cve": per_cve,
            "aggregate": agg,
        }

    #  Pretty-print

    def print_baseline_metrics(self):
        """Print the baseline metrics table and exit."""
        if not self.baseline:
            print("No baseline loaded.")
            return

        metrics = self.baseline.get("metrics", {})
        scenarios = metrics.get("scenarios", {})
        total = self.baseline.get("total_cves", "?")

        print(f"\nCodeQL Baseline  (security-extended, {total} CVEs)")
        print("=" * 75)
        print(f"  {'Scenario':<10} {'Det':>5} {'FP':>5} {'Recall':>8} {'Prec':>8} {'F1':>8}")
        print("-" * 75)
        for sc in ("SM_C", "SM_A", "SF_C", "SF_A"):
            s = scenarios.get(sc, {})
            print(
                f"  {sc:<10} {s.get('detected', 0):>5} {s.get('false_positives', 0):>5}"
                f" {s.get('rate', 0):>7.2f}% {s.get('precision', 0):>7.2f}% {s.get('f1', 0):>7.2f}"
            )
        print("-" * 75)
        print(f"  CVE-R:      {metrics.get('CVE_R_percent', 0):.2f}%")
        print(f"  CVE-Rpatch: {metrics.get('CVE_Rpatch_percent', 0):.2f}%")
        print(f"  Avg scan:   {metrics.get('avg_scan_time_seconds', 0):.1f}s")

    def print_comparison(self, delta: dict):
        """Side-by-side baseline vs custom table."""
        if not delta:
            return

        print(f"\nComparison ({delta['common_cves']} common CVEs)")
        print("=" * 85)
        print(f"  {'Scenario':<10} {'B-Det':>6} {'C-Det':>6} {'B-FP':>6} {'C-FP':>6}"
              f" {'B-Prec':>8} {'C-Prec':>8} {'B-F1':>7} {'C-F1':>7}")
        print("-" * 85)

        for sc in ("SM_C", "SM_A", "SF_C", "SF_A"):
            a = delta["aggregate"].get(sc, {})
            print(
                f"  {sc:<10}"
                f" {a.get('baseline_detected', 0):>6}"
                f" {a.get('custom_detected', 0):>6}"
                f" {a.get('baseline_fp', 0):>6}"
                f" {a.get('custom_fp', 0):>6}"
                f" {a.get('baseline_precision', 0):>7.2f}%"
                f" {a.get('custom_precision', 0):>7.2f}%"
                f" {a.get('baseline_f1', 0):>6.2f}"
                f" {a.get('custom_f1', 0):>6.2f}"
            )
        print("-" * 85)

        # Per-CVE status summary
        statuses = {}
        for entry in delta.get("per_cve", []):
            s = entry["status"]
            statuses[s] = statuses.get(s, 0) + 1
        print("\nPer-CVE status:")
        for s in ("FP_FIXED", "FP_REMAINS", "NEW_FP", "UNCHANGED"):
            if statuses.get(s, 0):
                print(f"  {s:<15} {statuses[s]}")

#  CLI

def _resolve_project_head() -> Path:
    marker = "cross-bench-eval"
    p = Path(__file__).resolve()
    while p.name != marker:
        p = p.parent
    return p

def main():
    parser = argparse.ArgumentParser(
        description="Run Custom CodeQL and compare against baseline",
    )
    parser.add_argument(
        "--query-suite",
        choices=["code-scanning", "security-extended", "security-and-quality"],
        default="security-extended",
        help="CodeQL query suite (default: security-extended)",
    )
    parser.add_argument(
        "--baseline-only",
        action="store_true",
        help="Print baseline metrics and exit",
    )
    parser.add_argument(
        "cve_ids",
        nargs="*",
        metavar="CVE-ID",
        help="Optional CVE IDs to test (omit to run all)",
    )
    args = parser.parse_args()

    project_head = _resolve_project_head()
    runner = CustomCodeQLRunner(project_head)

    if args.baseline_only:
        runner.print_baseline_metrics()
        return

    # Auto-detect model extensions
    models_dir = project_head / "codeql_customizations" / "models"
    yml_files = list(models_dir.glob("*.yml")) if models_dir.exists() else []
    model_extensions_dir = models_dir if yml_files else None
    if model_extensions_dir:
        print(f"Model extensions: {len(yml_files)} .yml file(s) in {models_dir}")
    else:
        print("No model extensions detected")

    custom_results = runner.run(
        model_extensions_dir=model_extensions_dir,
        query_suite=args.query_suite,
        cve_ids=args.cve_ids or None,
    )

    # Compare with baseline
    delta = runner.compare_with_baseline(custom_results)
    if delta:
        runner.print_comparison(delta)

if __name__ == "__main__":
    main()
