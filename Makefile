# Makefile for Local DevSecOps Pipeline
# Simple CI alternative to GitLab for testing

.PHONY: help install clean build scan policy fix deploy metrics report all ci

# Default target
help:
	@echo "🛡️  DevSecOps Pipeline - Local Execution"
	@echo ""
	@echo "Available targets:"
	@echo "  make install    - Install required tools"
	@echo "  make build      - Build Docker image"
	@echo "  make scan       - Run all security scans"
	@echo "  make policy     - Check policy compliance"
	@echo "  make fix        - Run auto-fix engine"
	@echo "  make deploy     - Deploy to local environment"
	@echo "  make metrics    - Collect and display metrics"
	@echo "  make report     - Generate security report"
	@echo "  make ci         - Run complete pipeline"
	@echo "  make clean      - Clean up artifacts"
	@echo ""

# Install dependencies
install:
	@echo "📦 Installing required tools..."
	pip install semgrep pip-audit --break-system-packages || true
	@which trivy > /dev/null || echo "⚠️  Install Trivy: https://aquasecurity.github.io/trivy/"
	@which conftest > /dev/null || echo "⚠️  Install Conftest: https://www.conftest.dev/"
	@which gitleaks > /dev/null || echo "⚠️  Install Gitleaks: https://github.com/gitleaks/gitleaks"
	@echo "✅ Installation check complete"

# Build stage
build:
	@echo "🏗️  Building Docker image..."
	@if [ -f Dockerfile ]; then \
		docker build -t devsecops-app:latest . ; \
		echo "✅ Image built: devsecops-app:latest" ; \
	else \
		echo "⚠️  No Dockerfile found" ; \
	fi

# Security scanning stage
scan: scan-sast scan-deps scan-container scan-secrets
	@echo "✅ All security scans complete"

scan-sast:
	@echo ""
	@echo "🔍 Running SAST scan with Semgrep..."
	@semgrep scan --config=auto --json --output=semgrep-results.json . || true
	@if [ -f semgrep-results.json ]; then \
		HIGH=$$(jq '[.results[] | select(.extra.severity=="ERROR")] | length' semgrep-results.json 2>/dev/null || echo 0) ; \
		echo "   Found $$HIGH high-severity issues" ; \
	fi

scan-deps:
	@echo ""
	@echo "📦 Scanning dependencies..."
	@if [ -f requirements.txt ]; then \
		pip-audit --format=json --output=pip-audit-results.json -r requirements.txt || true ; \
		if [ -f pip-audit-results.json ]; then \
			VULNS=$$(jq '.vulnerabilities | length' pip-audit-results.json 2>/dev/null || echo 0) ; \
			echo "   Found $$VULNS vulnerable dependencies" ; \
		fi ; \
	else \
		echo "   No requirements.txt found" ; \
	fi

scan-container:
	@echo ""
	@echo "🐳 Scanning container image with Trivy..."
	@if docker images | grep -q devsecops-app; then \
		trivy image --format json --output trivy-results.json devsecops-app:latest || true ; \
		if [ -f trivy-results.json ]; then \
			CRITICAL=$$(jq '[.Results[].Vulnerabilities[]? | select(.Severity=="CRITICAL")] | length' trivy-results.json 2>/dev/null || echo 0) ; \
			echo "   Found $$CRITICAL critical vulnerabilities" ; \
		fi ; \
	else \
		echo "   No image found - run 'make build' first" ; \
	fi

scan-secrets:
	@echo ""
	@echo "🔐 Scanning for secrets with Gitleaks..."
	@gitleaks detect --source . --report-path gitleaks-results.json --redact --no-git || true
	@if [ -f gitleaks-results.json ]; then \
		SECRETS=$$(jq 'length' gitleaks-results.json 2>/dev/null || echo 0) ; \
		if [ $$SECRETS -gt 0 ]; then \
			echo "   ❌ CRITICAL: $$SECRETS secrets detected!" ; \
		else \
			echo "   ✅ No secrets detected" ; \
		fi ; \
	fi

# Policy-as-code stage
policy: policy-dockerfile policy-k8s
	@echo "✅ Policy checks complete"

policy-dockerfile:
	@echo ""
	@echo "📋 Checking Dockerfile policies..."
	@if [ -f Dockerfile ] && [ -f dockerfile_policies.rego ]; then \
		conftest test Dockerfile --policy dockerfile_policies.rego --output json > dockerfile-policy-results.json || true ; \
		conftest test Dockerfile --policy dockerfile_policies.rego || true ; \
	else \
		echo "   Missing Dockerfile or policy file" ; \
	fi

policy-k8s:
	@echo ""
	@echo "☸️  Checking Kubernetes policies..."
	@if [ -d k8s ] && [ -f k8s_policies.rego ]; then \
		conftest test k8s/*.yaml --policy k8s_policies.rego --output json > k8s-policy-results.json || true ; \
		conftest test k8s/*.yaml --policy k8s_policies.rego || true ; \
	else \
		echo "   No K8s manifests or policy found" ; \
	fi

# Auto-fix stage
fix:
	@echo ""
	@echo "🔧 Running auto-fix engine..."
	@python3 autofix_engine.py --path .
	@echo ""
	@if [ -f SECURITY_FIXES.json ]; then \
		FIXES=$$(jq '.summary.total_fixes_applied' SECURITY_FIXES.json) ; \
		MANUAL=$$(jq '.summary.manual_review_required' SECURITY_FIXES.json) ; \
		echo "✅ Applied $$FIXES automatic fixes" ; \
		echo "⚠️  $$MANUAL issues require manual review" ; \
		echo "" ; \
		echo "📄 Review fixes: cat SECURITY_FIXES.md" ; \
	fi

# Deployment stage
deploy:
	@echo ""
	@echo "🚀 Deploying to local environment..."
	@if docker images | grep -q devsecops-app; then \
		docker run -d -p 8080:8080 --name devsecops-app devsecops-app:latest || true ; \
		echo "✅ Application deployed at http://localhost:8080" ; \
	else \
		echo "❌ No image found - run 'make build' first" ; \
	fi

# Stop deployment
stop:
	@echo "🛑 Stopping application..."
	@docker stop devsecops-app 2>/dev/null || true
	@docker rm devsecops-app 2>/dev/null || true
	@echo "✅ Application stopped"

# Metrics collection
metrics:
	@echo ""
	@echo "📊 Collecting security metrics..."
	@python3 security_metrics.py --collect
	@echo ""
	@python3 security_metrics.py --report --days 30

# Generate dashboard
dashboard:
	@echo ""
	@echo "📈 Generating HTML dashboard..."
	@python3 security_metrics.py --dashboard
	@echo "✅ Dashboard created: dashboard.html"
	@echo "   Open with: open dashboard.html (macOS) or xdg-open dashboard.html (Linux)"

# Generate comprehensive report
report:
	@echo ""
	@echo "📄 Generating security report..."
	@echo "# 🛡️ Security Scan Report" > security-report.md
	@echo "" >> security-report.md
	@echo "**Date:** $$(date)" >> security-report.md
	@echo "**Commit:** $$(git rev-parse --short HEAD 2>/dev/null || echo 'unknown')" >> security-report.md
	@echo "" >> security-report.md
	@echo "## 📊 Summary" >> security-report.md
	@echo "" >> security-report.md
	@if [ -f semgrep-results.json ]; then \
		echo "### SAST Findings" >> security-report.md ; \
		jq -r '.results | group_by(.extra.severity) | map({severity: .[0].extra.severity, count: length}) | .[] | "- \(.severity): \(.count)"' semgrep-results.json >> security-report.md 2>/dev/null || echo "- No data" >> security-report.md ; \
		echo "" >> security-report.md ; \
	fi
	@if [ -f pip-audit-results.json ]; then \
		echo "### Dependency Vulnerabilities" >> security-report.md ; \
		VULN_COUNT=$$(jq '.vulnerabilities | length' pip-audit-results.json 2>/dev/null || echo 0) ; \
		echo "- Total: $$VULN_COUNT" >> security-report.md ; \
		echo "" >> security-report.md ; \
	fi
	@if [ -f SECURITY_FIXES.json ]; then \
		echo "### Auto-Remediation" >> security-report.md ; \
		FIXES=$$(jq '.summary.total_fixes_applied' SECURITY_FIXES.json) ; \
		MANUAL=$$(jq '.summary.manual_review_required' SECURITY_FIXES.json) ; \
		echo "- Automatic fixes: $$FIXES" >> security-report.md ; \
		echo "- Manual review: $$MANUAL" >> security-report.md ; \
	fi
	@echo "✅ Report generated: security-report.md"

# Complete CI pipeline
ci: clean build scan policy fix metrics report
	@echo ""
	@echo "╔════════════════════════════════════════════════════════╗"
	@echo "║  ✅ DevSecOps Pipeline Complete                       ║"
	@echo "╚════════════════════════════════════════════════════════╝"
	@echo ""
	@echo "📄 Generated artifacts:"
	@echo "   - semgrep-results.json"
	@echo "   - trivy-results.json"
	@echo "   - SECURITY_FIXES.md"
	@echo "   - security-report.md"
	@echo "   - security_metrics.db"
	@echo ""
	@echo "📊 View dashboard:"
	@echo "   make dashboard"
	@echo ""
	@echo "🚀 Deploy application:"
	@echo "   make deploy"
	@echo ""

# Clean up
clean:
	@echo "🧹 Cleaning up artifacts..."
	@rm -f semgrep-results.json semgrep.sarif
	@rm -f pip-audit-results.json
	@rm -f trivy-results.json trivy.sarif
	@rm -f gitleaks-results.json
	@rm -f dockerfile-policy-results.json
	@rm -f k8s-policy-results.json
	@rm -f SECURITY_FIXES.json SECURITY_FIXES.md
	@rm -f security-report.md
	@docker rmi devsecops-app:latest 2>/dev/null || true
	@echo "✅ Cleanup complete"

# Quick start for demo
demo: clean
	@echo "🎬 Running demo pipeline..."
	@echo ""
	@echo "Step 1: Building vulnerable application..."
	@cp Dockerfile.vulnerable Dockerfile
	@make build
	@echo ""
	@echo "Step 2: Running security scans..."
	@make scan
	@echo ""
	@echo "Step 3: Checking policies..."
	@make policy
	@echo ""
	@echo "Step 4: Auto-fixing issues..."
	@make fix
	@echo ""
	@echo "Step 5: Collecting metrics..."
	@make metrics
	@echo ""
	@echo "✅ Demo complete! Review SECURITY_FIXES.md for results"
