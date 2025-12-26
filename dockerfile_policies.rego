# Dockerfile Security Policies
# Use with: conftest test Dockerfile --policy dockerfile_policies.rego

package dockerfile

# METADATA
# title: Dockerfile Security Policies
# description: Comprehensive security policies for Docker container images
# authors:
# - DevSecOps Team

import future.keywords.contains
import future.keywords.if
import future.keywords.in

##############################################################################
# CRITICAL SEVERITY POLICIES
##############################################################################

# POLICY: Base image must not use 'latest' tag
deny[msg] {
    input[i].Cmd == "from"
    val := input[i].Value
    contains(val[j], ":latest")
    
    msg := sprintf("❌ CRITICAL: Line %d - Base image uses 'latest' tag. Pin to specific version for reproducibility.", [i])
}

# POLICY: Container must not run as root
deny[msg] {
    not has_user_directive
    
    msg := "❌ CRITICAL: No USER directive found. Containers should not run as root."
}

has_user_directive {
    input[_].Cmd == "user"
    input[_].Value[_] != "root"
    input[_].Value[_] != "0"
}

# POLICY: No secrets in build arguments or environment
deny[msg] {
    input[i].Cmd == "arg"
    val := input[i].Value[_]
    contains(lower(val), secret_keyword)
    
    msg := sprintf("❌ CRITICAL: Line %d - Possible secret in ARG: %s. Use Docker secrets or external secret management.", [i, val])
}

deny[msg] {
    input[i].Cmd == "env"
    val := input[i].Value[_]
    is_secret_like(val)
    
    msg := sprintf("❌ CRITICAL: Line %d - Possible hardcoded secret in ENV: %s. Use runtime secrets.", [i, mask_secret(val)])
}

secret_keyword := ["password", "secret", "key", "token", "credential"][_]

is_secret_like(str) {
    contains(lower(str), "password=")
}

is_secret_like(str) {
    contains(lower(str), "secret=")
}

is_secret_like(str) {
    contains(lower(str), "api_key=")
}

is_secret_like(str) {
    contains(lower(str), "token=")
}

mask_secret(str) = masked {
    parts := split(str, "=")
    count(parts) > 1
    masked := sprintf("%s=***REDACTED***", [parts[0]])
}

mask_secret(str) = str {
    parts := split(str, "=")
    count(parts) == 1
}

##############################################################################
# HIGH SEVERITY POLICIES
##############################################################################

# POLICY: Use specific, minimal base images
warn[msg] {
    input[i].Cmd == "from"
    val := input[i].Value[_]
    contains(val, "ubuntu")
    not contains(val, "-slim")
    not contains(val, "-minimal")
    
    msg := sprintf("⚠️  HIGH: Line %d - Consider using Ubuntu minimal variant (ubuntu:22.04-minimal) to reduce attack surface.", [i])
}

# POLICY: Avoid running apt/yum without cleanup
deny[msg] {
    input[i].Cmd == "run"
    val := concat(" ", input[i].Value)
    contains(val, "apt-get install")
    not contains(val, "rm -rf /var/lib/apt/lists/*")
    
    msg := sprintf("❌ HIGH: Line %d - apt-get install without cleanup. Reduces image size and removes package cache.", [i])
}

deny[msg] {
    input[i].Cmd == "run"
    val := concat(" ", input[i].Value)
    contains(val, "yum install")
    not contains(val, "yum clean all")
    
    msg := sprintf("❌ HIGH: Line %d - yum install without cleanup. Add 'yum clean all' to reduce image size.", [i])
}

# POLICY: COPY/ADD should specify ownership
warn[msg] {
    input[i].Cmd == "copy"
    not contains(concat(" ", input[i].Flags), "--chown")
    
    msg := sprintf("⚠️  HIGH: Line %d - COPY without --chown flag. Explicitly set file ownership.", [i])
}

# POLICY: Healthcheck should be defined for long-running services
warn[msg] {
    not has_healthcheck
    has_exposed_port
    
    msg := "⚠️  HIGH: No HEALTHCHECK instruction. Container orchestrators rely on health checks for availability."
}

has_healthcheck {
    input[_].Cmd == "healthcheck"
}

has_exposed_port {
    input[_].Cmd == "expose"
}

##############################################################################
# MEDIUM SEVERITY POLICIES
##############################################################################

# POLICY: Use COPY instead of ADD (unless extracting archives)
warn[msg] {
    input[i].Cmd == "add"
    val := concat(" ", input[i].Value)
    not contains(val, ".tar")
    not contains(val, ".zip")
    
    msg := sprintf("⚠️  MEDIUM: Line %d - Use COPY instead of ADD for files. ADD has implicit extraction behavior.", [i])
}

# POLICY: Avoid using sudo in Dockerfiles
deny[msg] {
    input[i].Cmd == "run"
    val := concat(" ", input[i].Value)
    contains(val, "sudo ")
    
    msg := sprintf("❌ MEDIUM: Line %d - Avoid sudo in containers. Run commands as appropriate user or use multi-stage builds.", [i])
}

# POLICY: Pin package versions
warn[msg] {
    input[i].Cmd == "run"
    val := concat(" ", input[i].Value)
    package_install_without_version(val)
    
    msg := sprintf("⚠️  MEDIUM: Line %d - Package install without version pinning. Pin versions for reproducibility.", [i])
}

package_install_without_version(cmd) {
    contains(cmd, "pip install")
    not contains(cmd, "==")
    not contains(cmd, "requirements.txt")
}

package_install_without_version(cmd) {
    contains(cmd, "npm install")
    not contains(cmd, "@")
    not contains(cmd, "package.json")
}

# POLICY: Minimize layers by chaining RUN commands
warn[msg] {
    count_run_commands > 5
    
    msg := sprintf("⚠️  MEDIUM: %d separate RUN commands found. Consider chaining with && to reduce layers.", [count_run_commands])
}

count_run_commands = count {
    count := count([cmd | input[_].Cmd == "run"; cmd := true])
}

##############################################################################
# BEST PRACTICES
##############################################################################

# POLICY: Set appropriate WORKDIR
warn[msg] {
    not has_workdir
    has_copy_or_add
    
    msg := "💡 BEST PRACTICE: Set WORKDIR before COPY/ADD for clarity and consistency."
}

has_workdir {
    input[_].Cmd == "workdir"
}

has_copy_or_add {
    input[_].Cmd == "copy"
}

has_copy_or_add {
    input[_].Cmd == "add"
}

# POLICY: Label images with metadata
warn[msg] {
    not has_labels
    
    msg := "💡 BEST PRACTICE: Add LABEL instructions for image metadata (maintainer, version, description)."
}

has_labels {
    input[_].Cmd == "label"
}

# POLICY: Use specific SHELL form for clarity
warn[msg] {
    input[i].Cmd == "cmd"
    count(input[i].Value) == 1
    not starts_with_bracket(input[i].Value[0])
    
    msg := sprintf("💡 BEST PRACTICE: Line %d - Use exec form for CMD (JSON array syntax) to avoid shell interpretation.", [i])
}

starts_with_bracket(str) {
    startswith(str, "[")
}

##############################################################################
# Helper Functions
##############################################################################

lower(str) = output {
    output := lower(str)
}

# Convert input to lowercase for case-insensitive matching
to_lower(str) = lower {
    lower := lower(str)
}
