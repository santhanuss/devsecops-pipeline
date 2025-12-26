#!/usr/bin/env python3
"""
Auto-Fix Engine for DevSecOps Pipeline
Automatically remediates common security issues in Dockerfiles, dependencies, and K8s manifests
"""

import re
import os
import json
import subprocess
from pathlib import Path
from datetime import datetime
from typing import Dict, List, Tuple
from dataclasses import dataclass, asdict


@dataclass
class Fix:
    """Represents a security fix applied to a file"""
    file_path: str
    line_number: int
    issue_type: str
    original: str
    fixed: str
    severity: str
    auto_fixable: bool
    description: str


class AutoFixEngine:
    """Main engine for detecting and fixing security issues"""
    
    def __init__(self, repo_path: str = "."):
        self.repo_path = Path(repo_path)
        self.fixes_applied: List[Fix] = []
        self.manual_review: List[Fix] = []
        
        # Base image version mapping (update as needed)
        self.base_image_versions = {
            'ubuntu': '22.04',
            'debian': '12-slim',
            'python': '3.11-slim',
            'node': '20-alpine',
            'nginx': '1.25-alpine',
            'alpine': '3.19',
        }
    
    def scan_and_fix_all(self) -> Dict:
        """Run all fix operations and return summary"""
        print("🔍 Starting Auto-Fix Engine...")
        
        # Find and fix Dockerfiles
        for dockerfile in self.repo_path.rglob("Dockerfile*"):
            self.fix_dockerfile(dockerfile)
        
        # Fix Python dependencies
        for requirements in self.repo_path.rglob("requirements.txt"):
            self.fix_python_dependencies(requirements)
        
        # Fix Kubernetes manifests
        for k8s_file in self.repo_path.rglob("*.yaml"):
            if self._is_k8s_manifest(k8s_file):
                self.fix_k8s_manifest(k8s_file)
        
        # Fix common code issues
        for py_file in self.repo_path.rglob("*.py"):
            self.fix_python_code(py_file)
        
        # Generate report
        return self.generate_report()
    
    def fix_dockerfile(self, dockerfile_path: Path) -> None:
        """Fix common Dockerfile security issues"""
        print(f"📝 Analyzing {dockerfile_path}")
        
        with open(dockerfile_path, 'r') as f:
            lines = f.readlines()
        
        modified_lines = []
        has_user = False
        has_healthcheck = False
        
        for line_num, line in enumerate(lines, 1):
            original_line = line
            
            # Fix 1: Replace :latest tags
            if 'FROM' in line.upper() and ':latest' in line.lower():
                match = re.search(r'FROM\s+([a-zA-Z0-9_-]+):latest', line, re.IGNORECASE)
                if match:
                    base_image = match.group(1)
                    version = self.base_image_versions.get(base_image.lower(), '22.04')
                    new_line = re.sub(r':latest', f':{version}', line, flags=re.IGNORECASE)
                    
                    self.fixes_applied.append(Fix(
                        file_path=str(dockerfile_path),
                        line_number=line_num,
                        issue_type="DOCKERFILE_LATEST_TAG",
                        original=line.strip(),
                        fixed=new_line.strip(),
                        severity="MEDIUM",
                        auto_fixable=True,
                        description=f"Pinned base image version to {version}"
                    ))
                    line = new_line
            
            # Fix 2: Remove COPY --chown=root
            if 'COPY --chown=root' in line:
                new_line = line.replace('--chown=root', '--chown=appuser:appuser')
                self.fixes_applied.append(Fix(
                    file_path=str(dockerfile_path),
                    line_number=line_num,
                    issue_type="DOCKERFILE_ROOT_OWNERSHIP",
                    original=line.strip(),
                    fixed=new_line.strip(),
                    severity="HIGH",
                    auto_fixable=True,
                    description="Changed file ownership from root to non-root user"
                ))
                line = new_line
            
            # Detect existing USER directive
            if line.strip().upper().startswith('USER') and 'root' not in line.lower():
                has_user = True
            
            # Detect HEALTHCHECK
            if line.strip().upper().startswith('HEALTHCHECK'):
                has_healthcheck = True
            
            modified_lines.append(line)
        
        # Fix 3: Add non-root user if missing
        if not has_user:
            # Insert before CMD/ENTRYPOINT
            insert_idx = len(modified_lines)
            for idx, line in enumerate(modified_lines):
                if line.strip().upper().startswith(('CMD', 'ENTRYPOINT')):
                    insert_idx = idx
                    break
            
            user_block = [
                "\n# Auto-added: Non-root user for security\n",
                "RUN groupadd -r appuser && useradd -r -g appuser appuser\n",
                "USER appuser:appuser\n"
            ]
            
            modified_lines[insert_idx:insert_idx] = user_block
            
            self.fixes_applied.append(Fix(
                file_path=str(dockerfile_path),
                line_number=insert_idx,
                issue_type="DOCKERFILE_NO_USER",
                original="<missing>",
                fixed="USER appuser:appuser",
                severity="HIGH",
                auto_fixable=True,
                description="Added non-root user directive"
            ))
        
        # Fix 4: Add HEALTHCHECK if missing (for web apps)
        if not has_healthcheck and self._is_web_app_dockerfile(modified_lines):
            healthcheck = [
                "\n# Auto-added: Health check for container orchestration\n",
                "HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \\\n",
                "  CMD curl -f http://localhost:8080/health || exit 1\n"
            ]
            
            # Add before CMD/ENTRYPOINT
            insert_idx = len(modified_lines)
            for idx, line in enumerate(modified_lines):
                if line.strip().upper().startswith(('CMD', 'ENTRYPOINT')):
                    insert_idx = idx
                    break
            
            modified_lines[insert_idx:insert_idx] = healthcheck
            
            self.fixes_applied.append(Fix(
                file_path=str(dockerfile_path),
                line_number=insert_idx,
                issue_type="DOCKERFILE_NO_HEALTHCHECK",
                original="<missing>",
                fixed="HEALTHCHECK --interval=30s ...",
                severity="MEDIUM",
                auto_fixable=True,
                description="Added health check for container monitoring"
            ))
        
        # Write back if changes were made
        if self.fixes_applied:
            with open(dockerfile_path, 'w') as f:
                f.writelines(modified_lines)
            print(f"✅ Applied {len(self.fixes_applied)} fixes to {dockerfile_path}")
    
    def fix_python_dependencies(self, requirements_path: Path) -> None:
        """Fix Python dependency vulnerabilities using pip-audit"""
        print(f"📦 Checking dependencies in {requirements_path}")
        
        try:
            # Run pip-audit with auto-fix
            result = subprocess.run(
                ['pip-audit', '--fix', '--dry-run', '-r', str(requirements_path)],
                capture_output=True,
                text=True,
                timeout=60
            )
            
            if result.returncode != 0 and 'Found' in result.stdout:
                # Parse vulnerabilities
                vuln_count = len(re.findall(r'GHSA-|CVE-', result.stdout))
                
                self.manual_review.append(Fix(
                    file_path=str(requirements_path),
                    line_number=0,
                    issue_type="DEPENDENCY_VULNERABILITY",
                    original="<multiple packages>",
                    fixed="<requires manual review>",
                    severity="HIGH",
                    auto_fixable=False,
                    description=f"Found {vuln_count} vulnerable dependencies - run 'pip-audit --fix' manually"
                ))
                
                print(f"⚠️  Found {vuln_count} vulnerable dependencies (requires manual review)")
            else:
                print(f"✅ No vulnerable dependencies found")
                
        except FileNotFoundError:
            print("⚠️  pip-audit not installed - skipping dependency scan")
        except subprocess.TimeoutExpired:
            print("⚠️  Dependency scan timeout")
    
    def fix_k8s_manifest(self, manifest_path: Path) -> None:
        """Fix Kubernetes manifest security issues"""
        print(f"☸️  Analyzing {manifest_path}")
        
        with open(manifest_path, 'r') as f:
            content = f.read()
        
        modified = content
        
        # Fix 1: Remove privileged: true
        if re.search(r'privileged:\s*true', modified):
            modified = re.sub(
                r'privileged:\s*true',
                'privileged: false  # Auto-hardened: removed privileged mode',
                modified
            )
            
            self.fixes_applied.append(Fix(
                file_path=str(manifest_path),
                line_number=0,
                issue_type="K8S_PRIVILEGED_CONTAINER",
                original="privileged: true",
                fixed="privileged: false",
                severity="CRITICAL",
                auto_fixable=True,
                description="Removed privileged container mode"
            ))
        
        # Fix 2: Add resource limits if missing
        if 'kind: Deployment' in content and 'resources:' not in content:
            # This is a complex fix - add to manual review
            self.manual_review.append(Fix(
                file_path=str(manifest_path),
                line_number=0,
                issue_type="K8S_NO_RESOURCE_LIMITS",
                original="<missing>",
                fixed="<requires manual review>",
                severity="MEDIUM",
                auto_fixable=False,
                description="Missing resource limits - add requests/limits for CPU and memory"
            ))
        
        # Fix 3: Add security context if missing
        if 'kind: Pod' in content or 'kind: Deployment' in content:
            if 'securityContext:' not in content:
                self.manual_review.append(Fix(
                    file_path=str(manifest_path),
                    line_number=0,
                    issue_type="K8S_NO_SECURITY_CONTEXT",
                    original="<missing>",
                    fixed="<requires manual review>",
                    severity="HIGH",
                    auto_fixable=False,
                    description="Missing securityContext - add runAsNonRoot, readOnlyRootFilesystem"
                ))
        
        # Write back if changes were made
        if modified != content:
            with open(manifest_path, 'w') as f:
                f.write(modified)
            print(f"✅ Applied fixes to {manifest_path}")
    
    def fix_python_code(self, code_path: Path) -> None:
        """Fix common Python security issues"""
        
        # Skip this file itself
        if code_path.name == 'autofix_engine.py':
            return
        
        with open(code_path, 'r') as f:
            content = f.read()
        
        modified = content
        
        # Fix 1: Hardcoded secrets detection (simple patterns)
        secret_patterns = [
            (r'password\s*=\s*["\']([^"\']{8,})["\']', 'HARDCODED_PASSWORD'),
            (r'api_key\s*=\s*["\']([^"\']{16,})["\']', 'HARDCODED_API_KEY'),
            (r'token\s*=\s*["\']([^"\']{16,})["\']', 'HARDCODED_TOKEN'),
        ]
        
        for pattern, issue_type in secret_patterns:
            matches = re.finditer(pattern, content, re.IGNORECASE)
            for match in matches:
                self.manual_review.append(Fix(
                    file_path=str(code_path),
                    line_number=content[:match.start()].count('\n') + 1,
                    issue_type=issue_type,
                    original=match.group(0),
                    fixed="<use environment variable>",
                    severity="CRITICAL",
                    auto_fixable=False,
                    description=f"Hardcoded secret detected - move to environment variable"
                ))
        
        # Fix 2: Insecure random usage
        if 'random.random()' in content and 'import secrets' not in content:
            self.manual_review.append(Fix(
                file_path=str(code_path),
                line_number=0,
                issue_type="INSECURE_RANDOM",
                original="random.random()",
                fixed="secrets.SystemRandom()",
                severity="MEDIUM",
                auto_fixable=False,
                description="Use secrets module for cryptographic randomness"
            ))
    
    def _is_k8s_manifest(self, file_path: Path) -> bool:
        """Check if YAML file is a Kubernetes manifest"""
        try:
            with open(file_path, 'r') as f:
                content = f.read()
                return 'apiVersion:' in content and 'kind:' in content
        except:
            return False
    
    def _is_web_app_dockerfile(self, lines: List[str]) -> bool:
        """Heuristic to detect if Dockerfile is for a web app"""
        content = ''.join(lines).lower()
        web_indicators = ['flask', 'django', 'fastapi', 'express', 'nginx', 'expose 80', 'expose 8080']
        return any(indicator in content for indicator in web_indicators)
    
    def generate_report(self) -> Dict:
        """Generate comprehensive fix report"""
        report = {
            'timestamp': datetime.now().isoformat(),
            'summary': {
                'total_fixes_applied': len(self.fixes_applied),
                'manual_review_required': len(self.manual_review),
                'critical_issues': sum(1 for f in self.fixes_applied + self.manual_review if f.severity == 'CRITICAL'),
                'high_issues': sum(1 for f in self.fixes_applied + self.manual_review if f.severity == 'HIGH'),
                'medium_issues': sum(1 for f in self.fixes_applied + self.manual_review if f.severity == 'MEDIUM'),
            },
            'fixes_applied': [asdict(f) for f in self.fixes_applied],
            'manual_review': [asdict(f) for f in self.manual_review],
        }
        
        # Save to JSON
        report_path = self.repo_path / 'SECURITY_FIXES.json'
        with open(report_path, 'w') as f:
            json.dump(report, f, indent=2)
        
        # Generate markdown report
        self._generate_markdown_report(report)
        
        return report
    
    def _generate_markdown_report(self, report: Dict) -> None:
        """Generate human-readable markdown report"""
        md_lines = [
            "# 🛡️ Security Auto-Fix Report\n",
            f"**Generated:** {report['timestamp']}\n",
            "\n## 📊 Summary\n",
            f"- ✅ **Fixes Applied:** {report['summary']['total_fixes_applied']}",
            f"- ⚠️  **Manual Review Required:** {report['summary']['manual_review_required']}",
            f"- 🔴 **Critical Issues:** {report['summary']['critical_issues']}",
            f"- 🟠 **High Issues:** {report['summary']['high_issues']}",
            f"- 🟡 **Medium Issues:** {report['summary']['medium_issues']}\n",
        ]
        
        if self.fixes_applied:
            md_lines.append("\n## ✅ Automatically Fixed Issues\n")
            for fix in [asdict(f) for f in self.fixes_applied]:
                md_lines.extend([
                    f"### {fix['issue_type']} - {fix['severity']}",
                    f"**File:** `{fix['file_path']}` (Line {fix['line_number']})",
                    f"**Description:** {fix['description']}",
                    "```diff",
                    f"- {fix['original']}",
                    f"+ {fix['fixed']}",
                    "```\n"
                ])
        
        if self.manual_review:
            md_lines.append("\n## ⚠️  Issues Requiring Manual Review\n")
            for fix in [asdict(f) for f in self.manual_review]:
                md_lines.extend([
                    f"### {fix['issue_type']} - {fix['severity']}",
                    f"**File:** `{fix['file_path']}`",
                    f"**Description:** {fix['description']}",
                    f"**Recommendation:** {fix['fixed']}\n"
                ])
        
        report_path = self.repo_path / 'SECURITY_FIXES.md'
        with open(report_path, 'w') as f:
            f.write('\n'.join(md_lines))
        
        print(f"\n📄 Reports generated: SECURITY_FIXES.json and SECURITY_FIXES.md")


def main():
    """Main entry point"""
    import argparse
    
    parser = argparse.ArgumentParser(description='Auto-fix security issues in codebase')
    parser.add_argument('--path', default='.', help='Path to repository (default: current directory)')
    parser.add_argument('--commit', action='store_true', help='Auto-commit fixes to new branch')
    
    args = parser.parse_args()
    
    engine = AutoFixEngine(args.path)
    report = engine.scan_and_fix_all()
    
    print(f"\n{'='*60}")
    print(f"✅ Applied {report['summary']['total_fixes_applied']} automatic fixes")
    print(f"⚠️  {report['summary']['manual_review_required']} issues require manual review")
    print(f"{'='*60}\n")
    
    if args.commit and report['summary']['total_fixes_applied'] > 0:
        # Create new branch and commit
        timestamp = datetime.now().strftime('%Y%m%d-%H%M%S')
        branch_name = f"security/autofix-{timestamp}"
        
        subprocess.run(['git', 'checkout', '-b', branch_name])
        subprocess.run(['git', 'add', '.'])
        subprocess.run(['git', 'commit', '-m', f'chore: auto-fix security issues\n\nApplied {report["summary"]["total_fixes_applied"]} automatic security fixes'])
        
        print(f"🌿 Created branch: {branch_name}")
        print(f"💡 Review changes and merge if acceptable")


if __name__ == '__main__':
    main()
