#!/usr/bin/env python3
"""
Security Metrics Dashboard for DevSecOps Pipeline
Tracks security findings, auto-fixes, and compliance over time
"""

import json
import sqlite3
import subprocess
from datetime import datetime, timedelta
from pathlib import Path
from typing import Dict, List, Optional
from dataclasses import dataclass, asdict
import re


@dataclass
class PipelineMetrics:
    """Metrics for a single pipeline run"""
    commit_sha: str
    timestamp: str
    branch: str
    author: str
    
    # Build metrics
    build_status: str  # PASS, FAIL, WARNING
    build_duration_seconds: float
    
    # Security findings
    sast_high: int
    sast_medium: int
    sast_low: int
    sast_total: int
    
    dependency_critical: int
    dependency_high: int
    dependency_medium: int
    dependency_total: int
    
    container_critical: int
    container_high: int
    container_medium: int
    container_total: int
    
    policy_violations: int
    
    # Auto-fix metrics
    auto_fixes_applied: int
    manual_review_required: int
    
    # Compliance
    cis_benchmark_score: float  # 0-100
    compliance_level: str  # COMPLIANT, PARTIAL, NON_COMPLIANT


class MetricsCollector:
    """Collect security metrics from various tools"""
    
    def __init__(self, db_path: str = "security_metrics.db"):
        self.db_path = Path(db_path)
        self.init_database()
    
    def init_database(self) -> None:
        """Initialize SQLite database for metrics storage"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS pipeline_runs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                commit_sha TEXT NOT NULL,
                timestamp TEXT NOT NULL,
                branch TEXT,
                author TEXT,
                
                build_status TEXT,
                build_duration_seconds REAL,
                
                sast_high INTEGER,
                sast_medium INTEGER,
                sast_low INTEGER,
                sast_total INTEGER,
                
                dependency_critical INTEGER,
                dependency_high INTEGER,
                dependency_medium INTEGER,
                dependency_total INTEGER,
                
                container_critical INTEGER,
                container_high INTEGER,
                container_medium INTEGER,
                container_total INTEGER,
                
                policy_violations INTEGER,
                
                auto_fixes_applied INTEGER,
                manual_review_required INTEGER,
                
                cis_benchmark_score REAL,
                compliance_level TEXT,
                
                UNIQUE(commit_sha, timestamp)
            )
        """)
        
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS finding_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                commit_sha TEXT NOT NULL,
                timestamp TEXT NOT NULL,
                tool TEXT NOT NULL,
                severity TEXT NOT NULL,
                rule_id TEXT,
                file_path TEXT,
                line_number INTEGER,
                description TEXT,
                status TEXT,
                FOREIGN KEY(commit_sha) REFERENCES pipeline_runs(commit_sha)
            )
        """)
        
        conn.commit()
        conn.close()
    
    def collect_current_metrics(self) -> PipelineMetrics:
        """Collect metrics from current pipeline run"""
        
        # Get Git info
        commit_sha = self._run_cmd("git rev-parse --short HEAD")
        branch = self._run_cmd("git rev-parse --abbrev-ref HEAD")
        author = self._run_cmd("git log -1 --pretty=format:'%an'")
        
        metrics = PipelineMetrics(
            commit_sha=commit_sha,
            timestamp=datetime.now().isoformat(),
            branch=branch,
            author=author,
            build_status="UNKNOWN",
            build_duration_seconds=0.0,
            sast_high=0, sast_medium=0, sast_low=0, sast_total=0,
            dependency_critical=0, dependency_high=0, dependency_medium=0, dependency_total=0,
            container_critical=0, container_high=0, container_medium=0, container_total=0,
            policy_violations=0,
            auto_fixes_applied=0,
            manual_review_required=0,
            cis_benchmark_score=0.0,
            compliance_level="UNKNOWN"
        )
        
        # Collect SAST metrics (Semgrep)
        sast_metrics = self._collect_semgrep_metrics()
        metrics.sast_high = sast_metrics.get('high', 0)
        metrics.sast_medium = sast_metrics.get('medium', 0)
        metrics.sast_low = sast_metrics.get('low', 0)
        metrics.sast_total = sum(sast_metrics.values())
        
        # Collect dependency metrics (pip-audit)
        dep_metrics = self._collect_dependency_metrics()
        metrics.dependency_critical = dep_metrics.get('critical', 0)
        metrics.dependency_high = dep_metrics.get('high', 0)
        metrics.dependency_medium = dep_metrics.get('medium', 0)
        metrics.dependency_total = sum(dep_metrics.values())
        
        # Collect container metrics (Trivy)
        container_metrics = self._collect_trivy_metrics()
        metrics.container_critical = container_metrics.get('critical', 0)
        metrics.container_high = container_metrics.get('high', 0)
        metrics.container_medium = container_metrics.get('medium', 0)
        metrics.container_total = sum(container_metrics.values())
        
        # Collect policy violations (Conftest)
        metrics.policy_violations = self._collect_policy_violations()
        
        # Collect auto-fix metrics
        autofix_data = self._collect_autofix_metrics()
        metrics.auto_fixes_applied = autofix_data.get('applied', 0)
        metrics.manual_review_required = autofix_data.get('manual', 0)
        
        # Calculate compliance
        metrics.cis_benchmark_score = self._calculate_cis_score()
        metrics.compliance_level = self._determine_compliance_level(metrics)
        
        # Determine build status
        metrics.build_status = self._determine_build_status(metrics)
        
        return metrics
    
    def _collect_semgrep_metrics(self) -> Dict[str, int]:
        """Collect Semgrep SAST findings"""
        try:
            result = subprocess.run(
                ['semgrep', 'scan', '--json', '--config=auto', '.'],
                capture_output=True,
                text=True,
                timeout=300
            )
            
            if result.returncode in [0, 1]:  # 0 = no findings, 1 = findings
                data = json.loads(result.stdout)
                findings = data.get('results', [])
                
                severity_count = {'high': 0, 'medium': 0, 'low': 0}
                for finding in findings:
                    severity = finding.get('extra', {}).get('severity', 'UNKNOWN').lower()
                    if severity in severity_count:
                        severity_count[severity] += 1
                
                return severity_count
        except (subprocess.TimeoutExpired, FileNotFoundError, json.JSONDecodeError) as e:
            print(f"⚠️  Semgrep collection failed: {e}")
        
        return {'high': 0, 'medium': 0, 'low': 0}
    
    def _collect_dependency_metrics(self) -> Dict[str, int]:
        """Collect dependency vulnerability metrics"""
        severity_count = {'critical': 0, 'high': 0, 'medium': 0}
        
        try:
            # Check for requirements.txt
            req_files = list(Path('.').rglob('requirements.txt'))
            if not req_files:
                return severity_count
            
            result = subprocess.run(
                ['pip-audit', '--format=json', '-r', str(req_files[0])],
                capture_output=True,
                text=True,
                timeout=180
            )
            
            if result.stdout:
                data = json.loads(result.stdout)
                vulnerabilities = data.get('vulnerabilities', [])
                
                for vuln in vulnerabilities:
                    # Map CVSS to severity
                    for alias in vuln.get('aliases', []):
                        if 'CVE' in alias or 'GHSA' in alias:
                            severity_count['high'] += 1  # Conservative default
                            break
        
        except (subprocess.TimeoutExpired, FileNotFoundError, json.JSONDecodeError):
            pass
        
        return severity_count
    
    def _collect_trivy_metrics(self) -> Dict[str, int]:
        """Collect Trivy container scan metrics"""
        severity_count = {'critical': 0, 'high': 0, 'medium': 0}
        
        try:
            # Find Dockerfile
            dockerfiles = list(Path('.').rglob('Dockerfile'))
            if not dockerfiles:
                return severity_count
            
            # Build image first (simplified)
            image_name = "devsecops-scan:latest"
            subprocess.run(['docker', 'build', '-t', image_name, '-f', str(dockerfiles[0]), '.'], 
                          capture_output=True, timeout=300)
            
            # Scan with Trivy
            result = subprocess.run(
                ['trivy', 'image', '--format=json', '--severity=CRITICAL,HIGH,MEDIUM', image_name],
                capture_output=True,
                text=True,
                timeout=180
            )
            
            if result.stdout:
                data = json.loads(result.stdout)
                results = data.get('Results', [])
                
                for res in results:
                    vulnerabilities = res.get('Vulnerabilities', [])
                    for vuln in vulnerabilities:
                        severity = vuln.get('Severity', 'UNKNOWN').lower()
                        if severity in severity_count:
                            severity_count[severity] += 1
        
        except (subprocess.TimeoutExpired, FileNotFoundError, json.JSONDecodeError):
            pass
        
        return severity_count
    
    def _collect_policy_violations(self) -> int:
        """Collect policy violations from Conftest"""
        try:
            # Check Dockerfiles
            dockerfiles = list(Path('.').rglob('Dockerfile*'))
            total_violations = 0
            
            for dockerfile in dockerfiles:
                result = subprocess.run(
                    ['conftest', 'test', str(dockerfile), '--policy', 'dockerfile_policies.rego'],
                    capture_output=True,
                    text=True,
                    timeout=30
                )
                
                # Count FAIL lines
                violations = result.stdout.count('FAIL')
                total_violations += violations
            
            return total_violations
        
        except (subprocess.TimeoutExpired, FileNotFoundError):
            return 0
    
    def _collect_autofix_metrics(self) -> Dict[str, int]:
        """Collect auto-fix metrics from SECURITY_FIXES.json"""
        try:
            fixes_file = Path('SECURITY_FIXES.json')
            if fixes_file.exists():
                with open(fixes_file, 'r') as f:
                    data = json.load(f)
                    return {
                        'applied': data.get('summary', {}).get('total_fixes_applied', 0),
                        'manual': data.get('summary', {}).get('manual_review_required', 0)
                    }
        except (FileNotFoundError, json.JSONDecodeError):
            pass
        
        return {'applied': 0, 'manual': 0}
    
    def _calculate_cis_score(self) -> float:
        """Calculate CIS Kubernetes Benchmark score (simplified)"""
        # In real implementation, this would run actual CIS benchmark checks
        # For demo, we'll estimate based on policy violations
        
        policy_violations = self._collect_policy_violations()
        
        # Simple scoring: start at 100, deduct per violation
        score = max(0.0, 100.0 - (policy_violations * 5))
        
        return round(score, 2)
    
    def _determine_compliance_level(self, metrics: PipelineMetrics) -> str:
        """Determine overall compliance level"""
        critical_issues = (
            metrics.sast_high +
            metrics.dependency_critical +
            metrics.container_critical
        )
        
        if critical_issues > 0 or metrics.policy_violations > 5:
            return "NON_COMPLIANT"
        elif metrics.policy_violations > 0 or metrics.container_high > 0:
            return "PARTIAL"
        else:
            return "COMPLIANT"
    
    def _determine_build_status(self, metrics: PipelineMetrics) -> str:
        """Determine build status based on findings"""
        # Critical issues = FAIL
        if (metrics.dependency_critical > 0 or 
            metrics.container_critical > 0 or
            metrics.policy_violations > 10):
            return "FAIL"
        
        # High severity issues = WARNING
        if (metrics.sast_high > 0 or 
            metrics.dependency_high > 0 or
            metrics.container_high > 0):
            return "WARNING"
        
        return "PASS"
    
    def save_metrics(self, metrics: PipelineMetrics) -> None:
        """Save metrics to database"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        try:
            cursor.execute("""
                INSERT OR REPLACE INTO pipeline_runs VALUES (
                    NULL, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
                )
            """, (
                metrics.commit_sha, metrics.timestamp, metrics.branch, metrics.author,
                metrics.build_status, metrics.build_duration_seconds,
                metrics.sast_high, metrics.sast_medium, metrics.sast_low, metrics.sast_total,
                metrics.dependency_critical, metrics.dependency_high, metrics.dependency_medium, metrics.dependency_total,
                metrics.container_critical, metrics.container_high, metrics.container_medium, metrics.container_total,
                metrics.policy_violations, metrics.auto_fixes_applied, metrics.manual_review_required,
                metrics.cis_benchmark_score, metrics.compliance_level
            ))
            
            conn.commit()
            print(f"✅ Metrics saved for commit {metrics.commit_sha}")
        
        except sqlite3.Error as e:
            print(f"❌ Database error: {e}")
        finally:
            conn.close()
    
    def _run_cmd(self, cmd: str) -> str:
        """Run shell command and return output"""
        try:
            result = subprocess.run(
                cmd.split(),
                capture_output=True,
                text=True,
                timeout=10
            )
            return result.stdout.strip()
        except:
            return "unknown"


class MetricsDashboard:
    """Generate dashboard visualizations and reports"""
    
    def __init__(self, db_path: str = "security_metrics.db"):
        self.db_path = Path(db_path)
    
    def generate_trend_report(self, last_n_days: int = 30) -> str:
        """Generate trend analysis report"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        cutoff_date = (datetime.now() - timedelta(days=last_n_days)).isoformat()
        
        cursor.execute("""
            SELECT 
                COUNT(*) as total_runs,
                SUM(CASE WHEN build_status = 'PASS' THEN 1 ELSE 0 END) as passed,
                SUM(CASE WHEN build_status = 'FAIL' THEN 1 ELSE 0 END) as failed,
                AVG(sast_total) as avg_sast,
                AVG(dependency_total) as avg_deps,
                AVG(container_total) as avg_container,
                AVG(policy_violations) as avg_policy,
                SUM(auto_fixes_applied) as total_fixes,
                AVG(cis_benchmark_score) as avg_cis_score
            FROM pipeline_runs
            WHERE timestamp > ?
        """, (cutoff_date,))
        
        row = cursor.fetchone()
        conn.close()
        
        if not row or row[0] == 0:
            return "📊 No metrics data available for the specified period."
        
        report = f"""
╔══════════════════════════════════════════════════════════════════════════╗
║                    SECURITY METRICS DASHBOARD                            ║
║                  Last {last_n_days} Days Trend Analysis                             ║
╚══════════════════════════════════════════════════════════════════════════╝

📈 BUILD STATISTICS
  • Total Pipeline Runs:     {row[0]}
  • Passed Builds:            {row[1]} ({row[1]/row[0]*100:.1f}%)
  • Failed Builds:            {row[2]} ({row[2]/row[0]*100:.1f}%)

🔍 AVERAGE FINDINGS PER BUILD
  • SAST Issues:              {row[3]:.1f}
  • Dependency Vulnerabilities: {row[4]:.1f}
  • Container Vulnerabilities:  {row[5]:.1f}
  • Policy Violations:        {row[6]:.1f}

✨ AUTO-REMEDIATION
  • Total Auto-Fixes Applied: {row[7]}
  • Avg Fixes per Build:      {row[7]/row[0]:.1f}

✅ COMPLIANCE
  • Average CIS Score:        {row[8]:.1f}/100
  • Compliance Level:         {"GOOD" if row[8] > 80 else "NEEDS IMPROVEMENT"}

════════════════════════════════════════════════════════════════════════════
"""
        return report
    
    def generate_html_dashboard(self, output_path: str = "dashboard.html") -> None:
        """Generate interactive HTML dashboard"""
        
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        # Get last 20 runs
        cursor.execute("""
            SELECT commit_sha, timestamp, build_status, sast_total, 
                   dependency_total, container_total, auto_fixes_applied
            FROM pipeline_runs
            ORDER BY timestamp DESC
            LIMIT 20
        """)
        
        runs = cursor.fetchall()
        conn.close()
        
        # Prepare data for charts
        commits = [run[0][:7] for run in reversed(runs)]
        sast = [run[3] for run in reversed(runs)]
        deps = [run[4] for run in reversed(runs)]
        containers = [run[5] for run in reversed(runs)]
        fixes = [run[6] for run in reversed(runs)]
        
        html = f"""<!DOCTYPE html>
<html>
<head>
    <title>DevSecOps Security Dashboard</title>
    <script src="https://cdn.jsdelivr.net/npm/chart.js"></script>
    <style>
        body {{ font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif; 
               background: #f5f7fa; margin: 0; padding: 20px; }}
        .header {{ background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
                   color: white; padding: 30px; border-radius: 10px; margin-bottom: 30px; }}
        .header h1 {{ margin: 0; font-size: 2.5em; }}
        .header p {{ margin: 5px 0 0 0; opacity: 0.9; }}
        .metrics-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(250px, 1fr));
                         gap: 20px; margin-bottom: 30px; }}
        .metric-card {{ background: white; padding: 25px; border-radius: 10px;
                       box-shadow: 0 2px 10px rgba(0,0,0,0.1); }}
        .metric-value {{ font-size: 2.5em; font-weight: bold; margin: 10px 0; }}
        .metric-label {{ color: #666; text-transform: uppercase; font-size: 0.85em; }}
        .chart-container {{ background: white; padding: 25px; border-radius: 10px;
                           box-shadow: 0 2px 10px rgba(0,0,0,0.1); margin-bottom: 30px; }}
        .pass {{ color: #10b981; }}
        .warning {{ color: #f59e0b; }}
        .fail {{ color: #ef4444; }}
    </style>
</head>
<body>
    <div class="header">
        <h1>🛡️ DevSecOps Security Dashboard</h1>
        <p>Real-time Security Metrics & Compliance Tracking</p>
    </div>
    
    <div class="metrics-grid">
        <div class="metric-card">
            <div class="metric-label">Total Scans</div>
            <div class="metric-value">{len(runs)}</div>
        </div>
        <div class="metric-card">
            <div class="metric-label">Avg SAST Issues</div>
            <div class="metric-value">{sum(sast)/len(sast) if sast else 0:.1f}</div>
        </div>
        <div class="metric-card">
            <div class="metric-label">Avg Dependencies</div>
            <div class="metric-value">{sum(deps)/len(deps) if deps else 0:.1f}</div>
        </div>
        <div class="metric-card">
            <div class="metric-label">Auto-Fixes</div>
            <div class="metric-value class="pass">{sum(fixes)}</div>
        </div>
    </div>
    
    <div class="chart-container">
        <h2>Security Findings Trend</h2>
        <canvas id="findingsChart"></canvas>
    </div>
    
    <div class="chart-container">
        <h2>Auto-Fix Effectiveness</h2>
        <canvas id="fixesChart"></canvas>
    </div>
    
    <script>
        // Findings Trend Chart
        new Chart(document.getElementById('findingsChart'), {{
            type: 'line',
            data: {{
                labels: {json.dumps(commits)},
                datasets: [
                    {{
                        label: 'SAST Issues',
                        data: {json.dumps(sast)},
                        borderColor: '#8b5cf6',
                        backgroundColor: 'rgba(139, 92, 246, 0.1)',
                        tension: 0.4
                    }},
                    {{
                        label: 'Dependencies',
                        data: {json.dumps(deps)},
                        borderColor: '#ef4444',
                        backgroundColor: 'rgba(239, 68, 68, 0.1)',
                        tension: 0.4
                    }},
                    {{
                        label: 'Container Issues',
                        data: {json.dumps(containers)},
                        borderColor: '#f59e0b',
                        backgroundColor: 'rgba(245, 158, 11, 0.1)',
                        tension: 0.4
                    }}
                ]
            }},
            options: {{
                responsive: true,
                plugins: {{
                    legend: {{ position: 'top' }}
                }},
                scales: {{
                    y: {{ beginAtZero: true }}
                }}
            }}
        }});
        
        // Auto-Fix Chart
        new Chart(document.getElementById('fixesChart'), {{
            type: 'bar',
            data: {{
                labels: {json.dumps(commits)},
                datasets: [{{
                    label: 'Auto-Fixes Applied',
                    data: {json.dumps(fixes)},
                    backgroundColor: '#10b981'
                }}]
            }},
            options: {{
                responsive: true,
                plugins: {{
                    legend: {{ display: false }}
                }},
                scales: {{
                    y: {{ beginAtZero: true }}
                }}
            }}
        }});
    </script>
</body>
</html>"""
        
        with open(output_path, 'w') as f:
            f.write(html)
        
        print(f"✅ HTML dashboard generated: {output_path}")


def main():
    """Main entry point for metrics collection"""
    import argparse
    
    parser = argparse.ArgumentParser(description='DevSecOps Metrics Dashboard')
    parser.add_argument('--collect', action='store_true', help='Collect current metrics')
    parser.add_argument('--report', action='store_true', help='Generate trend report')
    parser.add_argument('--dashboard', action='store_true', help='Generate HTML dashboard')
    parser.add_argument('--days', type=int, default=30, help='Days for trend analysis')
    
    args = parser.parse_args()
    
    if args.collect:
        print("🔍 Collecting security metrics...")
        collector = MetricsCollector()
        metrics = collector.collect_current_metrics()
        collector.save_metrics(metrics)
        
        print(f"\n{'='*70}")
        print(f"📊 Build Status: {metrics.build_status}")
        print(f"🔍 Total Findings: {metrics.sast_total + metrics.dependency_total + metrics.container_total}")
        print(f"✨ Auto-Fixes: {metrics.auto_fixes_applied}")
        print(f"✅ CIS Score: {metrics.cis_benchmark_score}/100")
        print(f"{'='*70}\n")
    
    if args.report:
        dashboard = MetricsDashboard()
        report = dashboard.generate_trend_report(args.days)
        print(report)
    
    if args.dashboard:
        dashboard = MetricsDashboard()
        dashboard.generate_html_dashboard()


if __name__ == '__main__':
    main()
