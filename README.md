# Cross-Benchmark Java Vulnerability Detection Evaluation

Replication package for the SANER 2027 RENE submission: *"A Cross-Benchmark Evaluation of SAST Tools and LLMs for Java Vulnerability Detection"*.

Covers 9 SAST tools and 5 LLMs across 5 benchmarks (165 real-world Java CVEs, CWE-Bench-Java, Juliet, OWASP Benchmark, SecuriBench Micro) in standalone SAST, standalone LLM, and hybrid modes.

---

## Setup

Requires Python ≥ 3.9 and Java 21 (for bytecode-based SAST tools).

```bash
pip install -e .
pip install -e ".[notebooks]"   # for Jupyter
```

Set API keys as environment variables:

```bash
export OPENAI_API_KEY=sk-...
export ANTHROPIC_API_KEY=...
```

Granite and Qwen run via [Ollama](https://ollama.com/) (`ollama pull granite3.3`, `ollama pull qwen2.5-coder:32b`). DeepSeek needs a LiteLLM-compatible endpoint - set `LITELLM_API_BASE` and `LITELLM_API_KEY`, then update `api_base` in `src/testers/llm/llm_config.yaml`.

Each SAST tool must be installed separately. See the tool-specific tester in `src/testers/sast/` for CLI dependencies (CodeQL, SpotBugs, Horusec, etc.).

---

## Reproducing results

All raw results are in `results/`. The quickest path to reproducing the paper's tables and tests is:

```bash
jupyter notebook notebooks/results_analysis.ipynb      # main analysis (RQ1–RQ2, context results)
jupyter notebook notebooks/rq3_ablation_analysis.ipynb # RQ3 hybrid ablation
jupyter notebook notebooks/stat_tests.ipynb            # McNemar's tests, Wilson CIs
jupyter notebook notebooks/patch_verification.ipynb    # patch heuristic verification
```

To re-run scans from scratch, first rebuild the dataset (requires ~8 GB, Maven/Gradle):

```bash
python datasets/get_repos/01_fetch_repos.py
python datasets/get_repos/02_download_repos.py
python datasets/get_repos/03_extract_tags.py
python datasets/get_repos/04_repo_compiler.py
```

Then run SAST or LLM evaluations via `src/runners/` and `src/testers/llm/`. Juliet and SecuriBench require setting `JULIET_ROOT` and `SV_BENCH_ROOT` env vars to the respective dataset roots.

---

## Results layout

```
results/
├── method_diff_report.json          # method-level ground truth (real-world CVEs)
├── cwebench_method_diff_report.json # method-level ground truth (CWE-Bench)
├── sast/
│   ├── real_world/          # 9 tools × 165 CVEs (Patch% embedded)
│   ├── cwe_bench/           # 9 tools × CWE-Bench-Java
│   ├── juliet/              # 9 tools × Juliet
│   ├── owasp/               # aggregated SAST scorecard (9 tools)
│   └── securibench/         # 8 tools × SecuriBench (SpotBugs excluded)
├── llm/
│   ├── real_world/          # 5 models × 165 CVEs (patched FPR embedded)
│   ├── cwe_bench/           # 5 models, vulnerable + patched versions
│   ├── juliet/              # 5 models
│   ├── securibench/         # 5 models
│   ├── owasp/               # 5 models
│   ├── interprocedural/     # caller-context experiment (Claude, CWE-Bench)
│   └── prompt_study/        # 6 strategies × 3 context levels × 5 models
└── hybrid/
    ├── real_world_informed/          # informed SAST+LLM hybrid (RQ3, 5 models)
    └── real_world_informed_ablation/ # ablation: hybrid prompt without "not detected" status
```

---

## License

MIT
