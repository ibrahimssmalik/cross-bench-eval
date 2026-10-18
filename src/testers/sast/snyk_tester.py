"""SnykCode tester."""
import json
import subprocess
import time
import pandas as pd
from pathlib import Path

from src.testers import BaseTester
from src.testers import Finding

class SnykTester(BaseTester):
    def __init__(self):
        super().__init__("Snykcode")
        self.snyk_cwe_mapping = self.load_snyk_cwe_mapping()
        
        # Check if Snyk is installed and authenticated
        if self.check_snyk_available():
            print("✓ Snyk CLI found and authenticated\n")
        else:
            print("⚠️  Snyk CLI not found or not authenticated")
            print("   Install: npm install -g snyk")
            print("   Authenticate: snyk auth\n")
    
    def requires_compiled_code(self) -> bool:
        """Snyk Code works on source code, doesn't need JARs"""
        return False
    
    def run_scan(self, target: Path, target_type: str, is_vulnerable: bool) -> tuple[list[Finding], float]:
        """
        Run Snyk Code on a target
        
        Args:
            target: Path to repository or directory
            target_type: 'repo' or 'jar' (Snyk only works with 'repo')
        
        Returns:
            (findings, scan_time)
        """
        if target_type == 'jar':
            # Snyk Code can't scan JARs, only source code
            print(f"  ⚠️  Snyk Code requires source code, not JARs")
            return [], 0.0
        
        return self.scan_repository(target, is_vulnerable)
    
    def scan_repository(self, repo_path: Path, is_vulnerable: bool) -> tuple[list[Finding], float]:
        """
        Run Snyk Code on a repository directory
        
        Args:
            repo_path: Path to repository (already checked out to correct tag)
            is_vulnerable: Whether the target is known to be vulnerable
        Returns:
            (findings, scan_time)
        """
        start_time = time.time()

        scope = "[VUL]" if is_vulnerable else "[PAT]"

        source_dirs = self.find_source_directories(repo_path)
        
        try:
            # scan_target = source_dirs[0] if source_dirs else repo_path
            scan_target = repo_path # Snyk Code can handle large repos, no need to limit to source dirs
            
            # Run Snyk Code with JSON output
            cmd = ["snyk", "code", "test", "--json", str(scan_target)]
            
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=3600 # 60 minute timeout
            )
            
            scan_time = time.time() - start_time
            
            # Snyk returns:
            # 0 = no vulnerabilities found
            # 1 = vulnerabilities found (not an error!)
            # 2 = failure, retry
            # 3 = no supported projects
            if result.returncode >= 2:
                print(f"  ⚠️  Snyk failed with code {result.returncode}")
                if result.stderr:
                    print(f"     Error: {result.stderr[:200]}")
                return [], scan_time
            
            # Parse JSON output
            if result.stdout:
                try:
                    output = json.loads(result.stdout)
                    findings = self.parse_json_output(output, repo_path)

                    if findings:
                        print(f"  ✓ {scope} Found {len(findings)} potential issues ({scan_time:.1f}s)")
                    else:
                        print(f"  ✓ {scope} No issues found ({scan_time:.1f}s)")
                    
                    return findings, scan_time
                
                except json.JSONDecodeError as e:
                    print(f"  ⚠️  JSON parse error: {e}")
                    return [], scan_time
            else:
                print(f"  ✓ {scope} No issues found ({scan_time:.1f}s)")
                return [], scan_time
        
        except subprocess.TimeoutExpired:
            print(f"  ⚠️  Snyk timeout after 60 minutes")
            return [], 3600.0
        except FileNotFoundError:
            print(f"  ❌ Snyk not found - is it installed?")
            return [], 0.0
        except Exception as e:
            print(f"  ❌ Snyk error: {e}")
            return [], time.time() - start_time
    
    def parse_json_output(self, output: dict, repo_path: Path) -> list[Finding]:
        """
        Parse Snyk Code JSON output to Finding objects
        """
        findings = []
        
        # Snyk Code uses SARIF format
        if not output or 'runs' not in output:
            return findings
        
        for run in output.get('runs', []):
            # Build rule ID -> CWE mapping from rules section
            rules = run.get('tool', {}).get('driver', {}).get('rules', [])
            rule_cwe_map = {}
            
            for rule in rules:
                rule_id = rule.get('id', '')
                properties = rule.get('properties', {})
                cwes = properties.get('cwe', [])
                
                normalized = []
                for c in cwes:
                    cwe = str(c).strip()
                    if not cwe.startswith('CWE-'):
                        cwe = f"CWE-{cwe}"
                    normalized.append(cwe)
                
                if normalized:
                    rule_cwe_map[rule_id] = normalized
            
            # Parse results
            for result in run.get('results', []):
                # Extract rule ID
                rule_id = result.get('ruleId', '')
                
                # Get CWE from rule mapping
                cwe_weakness = rule_cwe_map.get(rule_id)
                
                # Extract location
                locations = result.get('locations', [])
                if not locations:
                    continue
                
                physical_location = locations[0].get('physicalLocation', {})
                artifact = physical_location.get('artifactLocation', {})
                region = physical_location.get('region', {})
                
                # Get file path
                file_uri = artifact.get('uri', '')
                
                # Snyk URIs can be absolute or relative
                if file_uri.startswith('file://'):
                    file_path = Path(file_uri[7:])
                else:
                    file_path = Path(file_uri)
                
                # Make relative to repo_path
                try:
                    rel_path = file_path.relative_to(repo_path)
                except ValueError:
                    # Path is already relative
                    rel_path = file_path

                # Filter out non-source files (use BaseTester helper)
                if not self.is_source_file(str(rel_path)):
                    continue
                
                # Extract line numbers
                start_line = region.get('startLine', 0)
                end_line = region.get('endLine', start_line)
                
                # Extract message
                message_obj = result.get('message', {})
                message = message_obj.get('text', '')
                
                # Extract severity
                # Snyk levels: "error" (high), "warning" (medium), "note" (low)
                level = result.get('level', 'warning')
                severity_map = {
                    'error': 'HIGH',
                    'warning': 'MEDIUM',
                    'note': 'LOW'
                }
                severity = severity_map.get(level, 'MEDIUM')
                
                finding = Finding(
                    file_path=str(rel_path),
                    line_number=start_line,
                    end_line=end_line,
                    rule_id=rule_id,
                    cwe_id=cwe_weakness,
                    message=message,
                    severity=severity
                )
                
                findings.append(finding)
        
        return findings
    
    def load_snyk_cwe_mapping(self) -> dict[str, str]:
        """
        Load CWE weakness -> CWE-1000 class mapping
        """
        # Find project root
        project_head = 'cross-bench-eval'
        git_dataset_path = Path(__file__).resolve()
        while git_dataset_path.name != project_head:
            git_dataset_path = git_dataset_path.parent
        
        # Try to load CodeQL Excel mapping
        codeql_xlsx_path = (git_dataset_path / 'datasets' / 'Real_world_vulnerability_dataset' / 'CWE_mapping' / 'CodeQL.xlsx')
        
        mapping = {}
        
        if codeql_xlsx_path.exists():
            try:
                df = pd.read_excel(codeql_xlsx_path, sheet_name=0)
                
                # Find CWE columns
                cwe_col = None
                cwe1000_col = None
                
                for col in df.columns:
                    col_lower = str(col).lower()
                    if 'cwe' in col_lower and '1000' not in col_lower and cwe_col is None:
                        cwe_col = col
                    elif 'cwe' in col_lower and '1000' in col_lower and cwe1000_col is None:
                        cwe1000_col = col
                
                if cwe_col and cwe1000_col:
                    for _, row in df.iterrows():
                        cwe = row[cwe_col]
                        cwe_class = row[cwe1000_col]
                        
                        if pd.notna(cwe) and pd.notna(cwe_class):
                            cwe_str = str(cwe).strip()
                            if not cwe_str.startswith('CWE-'):
                                cwe_str = f"CWE-{cwe_str}"
                            
                            classes = str(cwe_class).split(',')
                            first_class = classes[0].strip()
                            if first_class.isdigit():
                                mapping[cwe_str] = f"CWE-{first_class}"
                            elif first_class.startswith('CWE-'):
                                mapping[cwe_str] = first_class
                
                print(f"✓ Loaded {len(mapping)} Snyk CWE mappings (from CodeQL baseline)\n")
            
            except Exception as e:
                print(f"⚠️  Could not load CWE mapping: {e}")
        else:
            print(f"⚠️  CWE mapping file not found: {codeql_xlsx_path}")
        
        return mapping
    
    def get_cwe_class_from_rule(self, rule_id: str | list[str]) -> str | list[str] | None:
        """
        Get CWE-1000 class from CWE weakness
        """
        if not rule_id:
            return None
        
        if isinstance(rule_id, list):
            return [
                self.snyk_cwe_mapping.get(cwe)
                for cwe in rule_id
                if cwe in self.snyk_cwe_mapping
            ]

        return self.snyk_cwe_mapping.get(rule_id)
    
    def check_snyk_available(self) -> bool:
        """Check if Snyk CLI is installed and authenticated"""
        try:
            # Check if installed
            result = subprocess.run(
                ['snyk', '--version'],
                capture_output=True,
                text=True,
                timeout=10
            )
            
            if result.returncode != 0:
                return False
            
            # Check if authenticated
            auth_result = subprocess.run(
                ['snyk', 'config', 'get', 'api'],
                capture_output=True,
                text=True,
                timeout=10
            )
            
            # If auth token exists, we're authenticated
            return auth_result.returncode == 0 and auth_result.stdout.strip()
        
        except (subprocess.TimeoutExpired, FileNotFoundError):
            return False
