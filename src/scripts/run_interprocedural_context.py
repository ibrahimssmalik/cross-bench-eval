import json
import time
import yaml
import argparse
from pathlib import Path
from dotenv import load_dotenv

from src.testers.llm.llm_patched_tester import LLMRealWorldTester, LLMCWEBenchPatchedBenchmarkTester
from src.parsers.cwe_bench_parser import load_source_code, load_patched_source_code
from src.testers.llm.caller_context_extractor import CallerContextExtractor

load_dotenv()


class InterproceduralBenchmarkTester(LLMCWEBenchPatchedBenchmarkTester):

    def _find_results_path(self, directory: Path) -> Path:
        p = directory / "results" / "llm" / "interprocedural"
        p.mkdir(parents=True, exist_ok=True)
        return p

    def _result_filename(self, model_name: str) -> str:
        return f"{model_name}_interprocedural_results.json"

    def _patched_result_filename(self, model_name: str) -> str:
        return f"{model_name}_interprocedural_patched_results.json"

    def _callers_filename(self, model_name: str) -> str:
        return f"{model_name}_interprocedural_callers.json"

    def save_callers(self, model_name: str, callers_context: dict):
        output_file = self.results_path / self._callers_filename(model_name)
        existing = {}
        if output_file.exists():
            with open(output_file) as f:
                existing = json.load(f)
        existing.update(callers_context)
        if self.analysis_state:
            with open(output_file, 'w') as f:
                json.dump(existing, f, indent=2)

    def load_cached_callers(self, model_name: str) -> dict:
        output_file = self.results_path / self._callers_filename(model_name)
        if not output_file.exists():
            return {}
        with open(output_file) as f:
            return json.load(f)

    def test_llm(self, llm_tester: LLMRealWorldTester, limit: int | None) -> tuple[list[dict], list[dict]]:
        self.analysis_state = False
        cves = self.parser.parse_all_cves(limit=limit)
        print(f"INTERPROCEDURAL CONTEXT | {llm_tester.model_name.upper()} | {len(cves)} CVEs")

        cached = self.load_cached_results(llm_tester.model_name)
        cached_patched = self.load_cached_patched_results(llm_tester.model_name)
        cached_callers = self.load_cached_callers(llm_tester.model_name)

        results_cache, patched_results_cache = [], []
        callers_cache = {}
        results, patched_results = [], []
        callers_batch = {}

        try:
            for idx, cve_info in enumerate(cves):
                if cve_info.cve_id in cached and cve_info.cve_id in cached_patched:
                    r = cached[cve_info.cve_id]
                    mf = r.get("method_findings", [])
                    pmf = cached_patched[cve_info.cve_id].get("method_findings", [])
                    if mf and pmf and not any(f.get("confidence") == "error" for f in mf + pmf):
                        print(f"[{idx+1}] {cve_info.cve_id} Cached *")
                        results.append(r)
                        patched_results.append(cached_patched[cve_info.cve_id])
                        if cve_info.cve_id in cached_callers:
                            callers_batch[cve_info.cve_id] = cached_callers[cve_info.cve_id]
                        continue

                load_source_code(cve_info)
                loadable = sum(1 for m in cve_info.vulnerable_methods if m.source_code is not None)
                if loadable > 30:
                    print(f"[{idx+1}/{len(cves)}] {cve_info.cve_id} SKIP ({loadable} methods, too many)")
                    continue

                patched_pairs = load_patched_source_code(cve_info)
                extractor = CallerContextExtractor(cve_info.project_source_dir, cve_info.buggy_commit)
                print(f"[{idx+1}/{len(cves)}] {cve_info.cve_id} ({cve_info.project_slug})...", end=" ")

                expected_cwe = cve_info.cwe_id
                sf_a = sf_c = sm_a = sm_c = False
                findings_with_callers = []   # (LLMFinding, num_callers)
                vuln_caller_entries = []     # saved to callers file
                total_time = 0

                # Vulnerable methods
                for method in cve_info.vulnerable_methods:
                    if method.source_code is None:
                        continue

                    callers = extractor.get_callers(method.method_name, exclude_file=method.file_path)
                    num_callers = len(callers)
                    code = (method.source_code + "\n\n// === CALLERS ===\n" + "\n\n".join(callers)
                            if callers else method.source_code)

                    finding = llm_tester.analyze_code(
                        code=code,
                        cve_id=cve_info.cve_id,
                        project_name=cve_info.project_slug,
                        cwe=expected_cwe,
                        method_num=len(findings_with_callers) + 1,
                        version="vulnerable",
                        file_path=method.file_path,
                        method_name=method.method_name,
                    )
                    if num_callers > 0:
                        finding.context_used = 'ic'
                    self.analysis_state = True
                    findings_with_callers.append((finding, num_callers))
                    total_time += finding.response_time

                    vuln_caller_entries.append({
                        "method_num": len(findings_with_callers),
                        "method_name": method.method_name,
                        "file_path": method.file_path,
                        "callers": callers,
                    })

                    if finding.detected:
                        sf_a = sm_a = True
                        if self.cwe_matches(finding.detected_cwe, expected_cwe):
                            sf_c = sm_c = True

                    time.sleep(0.5)

                if not findings_with_callers:
                    print("SKIP (no loadable methods)")
                    continue

                # Patched methods
                patched_findings_with_callers = []
                patched_caller_entries = []
                patched_total_time = 0

                if patched_pairs and cve_info.fix_commits:
                    patched_extractor = CallerContextExtractor(
                        cve_info.project_source_dir, cve_info.fix_commits[0]
                    )
                    for method, patched_code in patched_pairs:
                        callers = patched_extractor.get_callers(method.method_name, exclude_file=method.file_path)
                        num_callers = len(callers)
                        code = (patched_code + "\n\n// === CALLERS ===\n" + "\n\n".join(callers)
                                if callers else patched_code)

                        finding = llm_tester.analyze_code(
                            code=code,
                            cve_id=cve_info.cve_id,
                            project_name=cve_info.project_slug,
                            cwe=expected_cwe,
                            method_num=len(patched_findings_with_callers) + 1,
                            version="patched",
                            file_path=method.file_path,
                            method_name=method.method_name,
                        )
                        if num_callers > 0:
                            finding.context_used = 'ic'
                        patched_findings_with_callers.append((finding, num_callers))
                        patched_total_time += finding.response_time

                        patched_caller_entries.append({
                            "method_num": len(patched_findings_with_callers),
                            "method_name": method.method_name,
                            "file_path": method.file_path,
                            "callers": callers,
                        })

                        time.sleep(0.5)

                detected_in_patched = any(f.detected for f, _ in patched_findings_with_callers)
                callers_total = sum(n for _, n in findings_with_callers)

                def _fmt(fwc):
                    return [
                        {
                            "method_num": f.method_num,
                            "file_path": f.file_path,
                            "method_name": f.method_name,
                            "detected": f.detected,
                            "cwe": f.detected_cwe,
                            "confidence": f.confidence,
                            "confidence_score": f.confidence_score,
                            "reasoning": f.reasoning,
                            "time": f.response_time,
                            "context_used": f.context_used,
                            "callers_found": n,
                        }
                        for f, n in fwc
                    ]

                result = {
                    "cve_id": cve_info.cve_id,
                    "project_name": cve_info.project_slug,
                    "expected_cwe": expected_cwe,
                    "num_methods": len(findings_with_callers),
                    "callers_found": callers_total,
                    "sf_a": sf_a, "sf_c": sf_c, "sm_a": sm_a, "sm_c": sm_c,
                    "detected_in_patched": detected_in_patched,
                    "method_findings": _fmt(findings_with_callers),
                    "total_time": total_time,
                }
                patched_result = {
                    "cve_id": cve_info.cve_id,
                    "project_name": cve_info.project_slug,
                    "expected_cwe": expected_cwe,
                    "num_methods": len(patched_findings_with_callers),
                    "detected_in_patched": detected_in_patched,
                    "method_findings": _fmt(patched_findings_with_callers),
                    "total_time": patched_total_time,
                }
                results.append(result)
                patched_results.append(patched_result)
                callers_batch[cve_info.cve_id] = {
                    "vulnerable": vuln_caller_entries,
                    "patched": patched_caller_entries,
                }

                status = "✓ SM-C" if sm_c else ("✓ SM-A" if sm_a else "✗ Missed")
                patch_tag = " FP" if detected_in_patched else ""
                caller_tag = f" [{callers_total} callers]" if callers_total else ""
                print(f"{status}{patch_tag}{caller_tag} ({total_time:.1f}s)")

                if (idx + 1) % 30 == 0:
                    results_cache.extend(results)
                    patched_results_cache.extend(patched_results)
                    callers_cache.update(callers_batch)
                    self.save_results(llm_tester.model_name, llm_tester.model_id.get("id"),
                                      results_cache, self.calculate_metrics(results_cache))
                    self.save_patched_results(llm_tester.model_name, llm_tester.model_id.get("id"),
                                              patched_results_cache, self.calculate_patched_metrics(patched_results_cache))
                    self.save_callers(llm_tester.model_name, callers_cache)
                    results, patched_results, callers_batch = [], [], {}

                if not llm_tester.is_local and (idx + 1) % 20 == 0:
                    print("Pausing 10s...")
                    time.sleep(10)

        except (KeyboardInterrupt, Exception) as e:
            if isinstance(e, KeyboardInterrupt):
                print("\nInterrupted.")
            else:
                print(f"\nError: {e}")
            results_cache.extend(results)
            patched_results_cache.extend(patched_results)
            callers_cache.update(callers_batch)

        if results:
            results_cache.extend(results)
        if patched_results:
            patched_results_cache.extend(patched_results)
        callers_cache.update(callers_batch)

        if results_cache:
            metrics = self.calculate_metrics(results_cache)
            self.save_results(llm_tester.model_name, llm_tester.model_id.get("id"), results_cache, metrics)
        if patched_results_cache:
            patched_metrics = self.calculate_patched_metrics(patched_results_cache)
            self.save_patched_results(llm_tester.model_name, llm_tester.model_id.get("id"),
                                      patched_results_cache, patched_metrics)
        if callers_cache:
            self.save_callers(llm_tester.model_name, callers_cache)

        return results_cache, patched_results_cache


def main():
    parser = argparse.ArgumentParser(description="Interprocedural context experiment on CWE-Bench-Java")
    parser.add_argument("models", nargs="+", help="Models to test (e.g. claude-lite)")
    parser.add_argument("--limit", type=int, default=100, help="Max CVEs (default: 100)")
    args = parser.parse_args()

    project_head = "cross-bench-eval"
    root = Path(__file__).resolve()
    while root.name != project_head:
        root = root.parent

    yaml_path = root / "src" / "testers" / "llm" / "llm_config.yaml"
    cwe_bench_root = root.parent / "cwe-bench-java"

    with open(yaml_path) as f:
        llm_info = yaml.safe_load(f)

    benchmark = InterproceduralBenchmarkTester(str(cwe_bench_root), root)

    for model_name in args.models:
        print(f"\n##### {model_name.upper()} | interprocedural | limit={args.limit} #####\n")
        llm_tester = LLMRealWorldTester(model_name=model_name, model_config=llm_info, context_level="nc")
        results, patched_results = benchmark.test_llm(llm_tester, limit=args.limit)
        if results:
            metrics = benchmark.calculate_metrics(results)
            patched_metrics = benchmark.calculate_patched_metrics(patched_results) if patched_results else None
            benchmark.print_summary(metrics, patched_metrics)


if __name__ == "__main__":
    main()
