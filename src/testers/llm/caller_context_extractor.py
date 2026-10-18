import subprocess
from pathlib import Path


class CallerContextExtractor:
    def __init__(self, repo_dir: Path, commit: str):
        self.repo_dir = repo_dir
        self.commit = commit

    def _git_show(self, file_path: str) -> list[str] | None:
        try:
            result = subprocess.run(
                ["git", "show", f"{self.commit}:{file_path}"],
                cwd=self.repo_dir, capture_output=True, encoding='utf-8', errors='replace',
                timeout=10,
            )
            return result.stdout.splitlines() if result.returncode == 0 else None
        except subprocess.TimeoutExpired:
            return None

    def _list_java_files(self) -> list[str]:
        try:
            result = subprocess.run(
                ["git", "ls-tree", "-r", "--name-only", self.commit],
                cwd=self.repo_dir, capture_output=True, text=True,
                timeout=30,
            )
            return [f for f in result.stdout.splitlines() if f.endswith(".java")]
        except subprocess.TimeoutExpired:
            return []

    def _enclosing_method(self, lines: list[str], call_idx: int) -> str | None:
        # Walk backward: } is +1, { is -1; depth < 0 means we've crossed the enclosing {
        depth = 0
        start = None
        for i in range(call_idx, -1, -1):
            depth += lines[i].count("}") - lines[i].count("{")
            if depth < 0:
                start = i
                break

        if start is None:
            return None

        depth = 0
        for j in range(start, len(lines)):
            depth += lines[j].count("{") - lines[j].count("}")
            if depth == 0 and j > start:
                return "\n".join(lines[start : j + 1])

        return "\n".join(lines[start : start + 60])

    def get_callers(self, method_name: str, max_callers: int = 5, exclude_file: str = None) -> list[str]:
        callers = []
        for file_path in self._list_java_files():
            if exclude_file and file_path == exclude_file:
                continue
            lines = self._git_show(file_path)
            if not lines:
                continue
            for i, line in enumerate(lines):
                if f"{method_name}(" in line and not line.lstrip().startswith("//"):
                    snippet = self._enclosing_method(lines, i)
                    if snippet:
                        callers.append(f"// {file_path}\n{snippet}")
                        if len(callers) >= max_callers:
                            return callers
        return callers
