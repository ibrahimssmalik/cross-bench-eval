import argparse
import json
import subprocess
from pathlib import Path

from src.parsers.cwe_bench_parser import CWEBenchParser, CWEBenchCVE
from src.testers import CVETestResult, Finding
from src.testers.base_tester import BaseTester, _map_cwe_to_pillar
from src.testers.sast.custom_codeql_tester import CustomCodeQLTester

def _normalize_cwe(cwe_id: str) -> str:
    """Normalize CWE IDs: CWE-022 → CWE-22 (strip leading zeros)."""
    if cwe_id and cwe_id.startswith("CWE-"):
        num = cwe_id[4:].lstrip("0")
        return f"CWE-{num}" if num else cwe_id
    return cwe_id

class CWEBenchCodeQLRunner:
    """
    Dual-version CodeQL scanner for CWE-Bench-Java.

    For each CVE:
      1. Checkout buggy_commit -> create CodeQL DB -> analyse -> collect findings
      2. Checkout fix_commits -> create CodeQL DB -> analyse -> collect findings
      3. Filter findings to fixed_files, evaluate SF-A/C, SM-A/C
      4. Restore repo to buggy_commit
    """

    def __init__(self, project_head: Path, cwe_bench_root: Path):
        self.project_head = project_head
        self.cwe_bench_root = cwe_bench_root
        self.parser = CWEBenchParser(str(cwe_bench_root))

    @staticmethod
    def _is_failed_result(d: dict) -> bool:
        vul_time = d.get("scan_time_vulnerable", 0)
        pat_time = d.get("scan_time_patched", 0)
        any_det = (
            d.get("SF_A", False) or d.get("SF_C", False)
            or d.get("SM_A", False) or d.get("SM_C", False)
        )
        # Failed = zero scan time (checkout/DB-creation failure), not just zero findings
        return vul_time < 0.5 and pat_time < 0.5 and not any_det

    @staticmethod
    def _finding_to_dict(f: Finding) -> dict:
        return {
            "file_path": f.file_path,
            "line_number": f.line_number,
            "end_line": f.end_line,
            "rule_id": f.rule_id,
            "cwe_id": f.cwe_id,
            "severity": f.severity,
            "message": f.message,
        }

    def _load_cached_results(self, output_file: Path) -> dict[str, dict]:
        """Return {cve_id: result_dict} for non-failed cached results."""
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

    @staticmethod
    def _checkout(repo_path: Path, commit: str) -> bool:
        """Checkout a commit in the repo. Returns True on success."""
        result = subprocess.run(
            ["git", "checkout", commit],
            cwd=repo_path,
            capture_output=True,
            text=True,
        )
        if result.returncode != 0:
            # Try cleaning untracked files that block checkout
            subprocess.run(
                ["git", "checkout", "--force", commit],
                cwd=repo_path,
                capture_output=True,
                text=True,
            )
            verify = subprocess.run(
                ["git", "rev-parse", "HEAD"],
                cwd=repo_path,
                capture_output=True,
                text=True,
            )
            return verify.stdout.strip().startswith(commit[:8])
        return True

    def _scan_version(self, tester: CustomCodeQLTester, repo_path: Path, commit: str, is_vulnerable: bool) -> tuple[list[Finding], float]:
        """Checkout commit, run CodeQL scan, return findings + time."""
        if not self._checkout(repo_path, commit):
            label = "vulnerable" if is_vulnerable else "patched"
            print(f"  -----Failed to checkout {label} commit {commit[:8]}")
            return [], 0.0

        findings, scan_time = tester.scan_repository(repo_path, is_vulnerable)
        return findings, scan_time

    def _evaluate_detection(self, cve: CWEBenchCVE, tester: CustomCodeQLTester, vul_findings: list[Finding], patch_findings: list[Finding],
        vul_time: float, patch_time: float) -> CVETestResult:
        """
        Evaluate detection across 4 scenarios, adapted for CWEBenchCVE.
        """
        expected_files = set(cve.fixed_files)
        expected_methods = cve.vulnerable_methods

        # Map CWE-Bench cwe_id to CWE-1000 pillar for correct-CWE comparison
        normalized_cwe = _normalize_cwe(cve.cwe_id)
        expected_cwe_class = tester.get_cwe_class_from_rule(normalized_cwe)
        if not expected_cwe_class:
            expected_cwe_class = _map_cwe_to_pillar(normalized_cwe)
        # Fallback: use the normalized CWE itself
        if not expected_cwe_class:
            expected_cwe_class = normalized_cwe

        sf_a = sf_c = sm_a = sm_c = False

        for finding in vul_findings:
            # Map finding CWE to pillar class
            finding_cwe_class = tester.get_cwe_class_from_rule(finding.rule_id)
            if not finding_cwe_class and finding.cwe_id:
                finding_cwe_class = _map_cwe_to_pillar(finding.cwe_id)

            # File-level detection (SF)
            if tester._file_matches_any_expected(finding.file_path, expected_files):
                sf_a = True
                if BaseTester.cwe_tp(finding_cwe_class, expected_cwe_class):
                    sf_c = True

            # Method-level detection (SM)
            for method in expected_methods:
                if method.start_line is None or method.end_line is None:
                    continue  # No line info - skip method-level check
                if tester._files_match(finding.file_path, method.file_path):
                    det_end = finding.end_line or finding.line_number
                    if tester.lines_overlap(
                        finding.line_number, det_end,
                        method.start_line, method.end_line,
                    ):
                        sm_a = True
                        if BaseTester.cwe_tp(finding_cwe_class, expected_cwe_class):
                            sm_c = True

        return CVETestResult(
            cve_id=cve.cve_id,
            project_name=cve.project_slug,
            detected_in_vulnerable=len(vul_findings) > 0,
            detected_in_patched=len(patch_findings) > 0,
            SF_A=sf_a,
            SF_C=sf_c,
            SM_A=sm_a,
            SM_C=sm_c,
            vulnerable_findings=vul_findings,
            patched_findings=patch_findings,
            expected_cwe=str(expected_cwe_class),
            scan_time_vulnerable=vul_time,
            scan_time_patched=patch_time,
        )

    def _scan_cve(self, cve: CWEBenchCVE, tester: CustomCodeQLTester, idx: int, total: int) -> dict:
        """Scan both versions of a CVE and return a complete result dict."""
        print(f"[{idx}/{total}] {cve.cve_id} ({cve.project_slug})")

        repo_path = cve.project_source_dir
        if not repo_path.exists():
            print(f"  -----Repo not found: {repo_path}")
            return self._empty_result_dict(cve, error="Repo not found")

        buggy = cve.buggy_commit
        fix = cve.fix_commits[0] if cve.fix_commits else None
        if not fix:
            print(f"  -----No fix commit available")
            return self._empty_result_dict(cve, error="No fix commit")

        # Verify fix commit is reachable
        check = subprocess.run(
            ["git", "cat-file", "-t", fix],
            cwd=repo_path,
            capture_output=True,
            text=True,
        )
        if check.returncode != 0:
            print(f"  -----Fix commit {fix[:8]} not fetched (run cwebench_fetch_fixes first)")
            return self._empty_result_dict(cve, error=f"Fix commit {fix[:8]} not fetched")

        # Scan vulnerable version (raw - all findings across the repo)
        vul_raw, vul_time = self._scan_version(tester, repo_path, buggy, is_vulnerable=True)

        # Scan patched version (raw)
        patch_raw, patch_time = self._scan_version(tester, repo_path, fix, is_vulnerable=False)

        # Restore repo to buggy commit
        self._checkout(repo_path, buggy)

        # Filter findings to fixed files (used for SF/SM evaluation)
        fixed_files = set(cve.fixed_files)
        vul_filtered = self._filter_to_files(vul_raw, fixed_files, tester)
        patch_filtered = self._filter_to_files(patch_raw, fixed_files, tester)

        # Evaluate SF-A/C, SM-A/C
        eval_result = self._evaluate_detection(
            cve, tester, vul_filtered, patch_filtered, vul_time, patch_time,
        )

        return self._result_to_dict(eval_result, cve=cve, vul_raw=vul_raw, patch_raw=patch_raw)

    @staticmethod
    def _filter_to_files(findings: list[Finding], target_files: set[str], tester: BaseTester) -> list[Finding]:
        """Keep only findings whose file matches a target file."""
        filtered = []
        for finding in findings:
            if tester._file_matches_any_expected(finding.file_path, target_files):
                filtered.append(finding)
        return filtered

    def _empty_result_dict(self, cve: CWEBenchCVE, error: str = "") -> dict:
        normalized = _normalize_cwe(cve.cwe_id)
        d = {
            "cve_id": cve.cve_id,
            "project_name": cve.project_slug,
            "cwe_id": cve.cwe_id,
            "expected_cwe": normalized,
            "buggy_commit": cve.buggy_commit,
            "fix_commit": cve.fix_commits[0] if cve.fix_commits else None,
            "fixed_files": cve.fixed_files,
            "detected_in_vulnerable": False,
            "detected_in_patched": False,
            "SF_A": False, "SF_C": False, "SM_A": False, "SM_C": False,
            # Filtered findings (in fixed files)
            "vulnerable_findings": [],
            "patched_findings": [],
            "findings_count_vulnerable": 0,
            "findings_count_patched": 0,
            # Raw findings (all findings across repo)
            "raw_vulnerable_findings": [],
            "raw_patched_findings": [],
            "raw_findings_count_vulnerable": 0,
            "raw_findings_count_patched": 0,
            "scan_time_vulnerable": 0.0,
            "scan_time_patched": 0.0,
        }
        if error:
            d["error"] = error
        return d

    def run(self, query_suite: str = "security-extended", model_extensions_dir: Path | None = None, cve_ids: list[str] | None = None,
            cwe_filter: list[str] | None = None, output_file: Path | None = None, no_resume: bool = False) -> dict:
        """Run dual-version CodeQL on CWE-Bench CVEs with resume support."""
        tester = CustomCodeQLTester(
            model_extensions_dir=model_extensions_dir,
            query_suite=query_suite,
        )

        all_cves = self.parser.parse_all_cves(cwe_filter=cwe_filter)

        # Filter to specific CVE IDs
        if cve_ids:
            id_set = set(cve_ids)
            all_cves = [c for c in all_cves if c.cve_id in id_set]
            missing = id_set - {c.cve_id for c in all_cves}
            if missing:
                print(f"Warning: CVEs not found: {', '.join(sorted(missing))}")

        # Filter to repos that exist
        testable = [c for c in all_cves if c.project_source_dir.exists()]
        print(f"\nTestable CVEs: {len(testable)} / {len(all_cves)}")

        # Output file - caller can override to avoid touching main results
        if output_file is None:
            output_dir = self.project_head / "results" / "sast" / "cwe_bench_custom"
            output_dir.mkdir(parents=True, exist_ok=True)
            output_file = output_dir / f"{query_suite}_codeql_cwe_bench_results.json"
        else:
            output_file = Path(output_file)
            output_file.parent.mkdir(parents=True, exist_ok=True)

        # Resume support (skipped when --no-resume)
        cached = {} if no_resume else self._load_cached_results(output_file)
        if cached:
            print(f"Resume: {len(cached)} cached results found")

        print(f"\nRunning Custom CodeQL on {len(testable)} CWE-Bench CVEs")
        print("=" * 50)

        results: list[dict] = []
        try:
            for idx, cve in enumerate(testable, 1):
                if cve.cve_id in cached:
                    print(f"[{idx}/{len(testable)}] {cve.cve_id} ({cve.project_slug}) - Cached *")
                    results.append(cached[cve.cve_id])
                    continue

                result_dict = self._scan_cve(cve, tester, idx, len(testable))
                results.append(result_dict)

                # Incremental save after each CVE
                self._save(output_file, query_suite, model_extensions_dir, testable, results)
        except KeyboardInterrupt:
            print("\n\nInterrupted by user.")

        # Final save
        output = self._save(output_file, query_suite, model_extensions_dir, testable, results)
        print(f"\nResults saved to: {output_file}")
        return output

    def _save(
        self,
        output_file: Path,
        query_suite: str,
        model_extensions_dir: Path | None,
        testable: list,
        results: list[dict],
    ) -> dict:
        metrics = self._calculate_metrics(results)
        output = {
            "tool": "CustomCodeQL",
            "dataset": "CWE-Bench-Java",
            "query_suite": query_suite,
            "has_model_extensions": model_extensions_dir is not None,
            "total_cves": len(testable),
            "results": results,
            "metrics": metrics,
        }
        with open(output_file, "w") as f:
            json.dump(output, f, indent=2)
        return output

    @staticmethod
    def _calculate_metrics(results: list[dict]) -> dict:
        total = len(results)
        if total == 0:
            return {}

        avg_time = sum(r.get("scan_time_vulnerable", 0) for r in results) / total
        scenarios = {}
        for sc in ("SF_A", "SF_C", "SM_A", "SM_C"):
            detected = sum(1 for r in results if r.get(sc))
            fp = sum(1 for r in results if r.get(sc) and r.get("detected_in_patched"))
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
        det_in_vul = sum(1 for r in results if r.get("detected_in_vulnerable"))
        det_in_patch = sum(1 for r in results if r.get("detected_in_patched"))
        return {
            "CVE_R_percent": round((sm_c["detected"] / total) * 100, 2),
            "CVE_Rpatch_percent": round((sm_c["false_positives"] / max(sm_c["detected"], 1)) * 100, 2),
            "detected_in_vulnerable": det_in_vul,
            "detected_in_patched": det_in_patch,
            "raw_fp_rate_percent": round(det_in_patch / det_in_vul * 100, 2) if det_in_vul else 0,
            "avg_scan_time_seconds": round(avg_time, 2),
            "scenarios": scenarios,
            "false_positives": sm_c["false_positives"],
            "total_detections": sm_c["detected"],
        }

    def _result_to_dict(
        self,
        r: CVETestResult,
        cve: CWEBenchCVE,
        vul_raw: list[Finding],
        patch_raw: list[Finding],
    ) -> dict:
        fd = self._finding_to_dict
        return {
            # Identity
            "cve_id": r.cve_id,
            "project_name": r.project_name,
            "cwe_id": cve.cwe_id,
            "expected_cwe": r.expected_cwe,
            # Commits scanned
            "buggy_commit": cve.buggy_commit,
            "fix_commit": cve.fix_commits[0] if cve.fix_commits else None,
            # Ground truth files used for filtering
            "fixed_files": cve.fixed_files,
            # Detection verdicts
            "detected_in_vulnerable": r.detected_in_vulnerable,
            "detected_in_patched": r.detected_in_patched,
            "SF_A": r.SF_A,
            "SF_C": r.SF_C,
            "SM_A": r.SM_A,
            "SM_C": r.SM_C,
            # Findings filtered to fixed_files (used for SF/SM evaluation)
            "vulnerable_findings": [fd(f) for f in r.vulnerable_findings],
            "patched_findings": [fd(f) for f in r.patched_findings],
            "findings_count_vulnerable": len(r.vulnerable_findings),
            "findings_count_patched": len(r.patched_findings),
            # Raw findings - everything CodeQL found across the whole repo
            "raw_vulnerable_findings": [fd(f) for f in vul_raw],
            "raw_patched_findings": [fd(f) for f in patch_raw],
            "raw_findings_count_vulnerable": len(vul_raw),
            "raw_findings_count_patched": len(patch_raw),
            # Timing
            "scan_time_vulnerable": r.scan_time_vulnerable,
            "scan_time_patched": r.scan_time_patched,
        }

    @staticmethod
    def print_metrics(output: dict):
        metrics = output.get("metrics", {})
        scenarios = metrics.get("scenarios", {})
        total = output.get("total_cves", "?")

        print(f"\nCWE-Bench CodeQL  ({output.get('query_suite', '?')}, {total} CVEs)")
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
        det_vul = metrics.get("detected_in_vulnerable", "?")
        det_pat = metrics.get("detected_in_patched", "?")
        print(f"  CVE-R:            {metrics.get('CVE_R_percent', 0):.2f}%")
        print(f"  CVE-Rpatch (SM_C):{metrics.get('CVE_Rpatch_percent', 0):.2f}%")
        print(f"  Raw det/vul:      {det_vul}   Raw det/patch: {det_pat}   Raw FP rate: {metrics.get('raw_fp_rate_percent', 0):.1f}%")
        print(f"  Avg scan:         {metrics.get('avg_scan_time_seconds', 0):.1f}s")


def _resolve_project_head() -> Path:
    """Walk up to find cross-bench-eval directory."""
    marker = "cross-bench-eval"
    p = Path(__file__).resolve()
    while p.name != marker and p != p.parent:
        p = p.parent
    return p

def _resolve_cwe_bench_root() -> Path:
    """Walk up to find code-analysis directory, then into cwe-bench-java."""
    p = Path(__file__).resolve()
    while p.name != "code-analysis" and p != p.parent:
        p = p.parent
    return p / "cwe-bench-java"

def main():
    ap = argparse.ArgumentParser(
        description="Run Custom CodeQL on CWE-Bench-Java (vulnerable + patched)",
    )
    ap.add_argument(
        "--query-suite",
        choices=["code-scanning", "security-extended", "security-and-quality"],
        default="security-extended",
        help="CodeQL query suite (default: security-extended)",
    )
    ap.add_argument(
        "--cwe-filter",
        nargs="*",
        metavar="CWE",
        help="Only test these CWE types (e.g. CWE-022 CWE-079)",
    )
    ap.add_argument(
        "--cve",
        nargs="*",
        metavar="CVE-ID",
        help="Only test these CVE IDs",
    )
    ap.add_argument(
        "--model-pack",
        metavar="DIR",
        default=None,
        help="Path to directory containing model extension .yml files. "
             "If omitted, auto-detects from codeql_customizations/models/",
    )
    ap.add_argument(
        "--no-model-pack",
        action="store_true",
        help="Disable model extensions entirely (overrides auto-detect and --model-pack)",
    )
    ap.add_argument(
        "--output",
        metavar="FILE",
        default=None,
        help="Output JSON file path. Defaults to "
             "results/sast/cwe_bench_custom/{suite}_codeql_cwe_bench_results.json",
    )
    ap.add_argument(
        "--no-resume",
        action="store_true",
        help="Force re-scan even if results already exist in the output file",
    )
    args = ap.parse_args()

    project_head = _resolve_project_head()
    cwe_bench_root = _resolve_cwe_bench_root()

    if not cwe_bench_root.exists():
        print(f"CWE-Bench not found at: {cwe_bench_root}")
        return

    # Resolve model extensions directory
    if args.no_model_pack:
        model_extensions_dir = None
        print("Model extensions: disabled (--no-model-pack)")
    elif args.model_pack:
        model_extensions_dir = Path(args.model_pack)
        yml_files = list(model_extensions_dir.glob("*.yml"))
        print(f"Model extensions: {len(yml_files)} .yml file(s) in {model_extensions_dir}")
    else:
        models_dir = project_head / "codeql_customizations" / "models"
        yml_files = list(models_dir.glob("*.yml")) if models_dir.exists() else []
        model_extensions_dir = models_dir if yml_files else None
        if model_extensions_dir:
            print(f"Model extensions (auto-detected): {len(yml_files)} .yml file(s) in {models_dir}")
        else:
            print("No model extensions detected")

    runner = CWEBenchCodeQLRunner(project_head, cwe_bench_root)
    output = runner.run(
        query_suite=args.query_suite,
        model_extensions_dir=model_extensions_dir,
        cve_ids=args.cve,
        cwe_filter=args.cwe_filter,
        output_file=Path(args.output) if args.output else None,
        no_resume=args.no_resume,
    )

    runner.print_metrics(output)


if __name__ == "__main__":
    main()
