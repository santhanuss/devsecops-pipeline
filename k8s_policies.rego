# Kubernetes Manifest Security Policies
# Use with: conftest test k8s-manifest.yaml --policy k8s_policies.rego

package kubernetes

import future.keywords.contains
import future.keywords.if
import future.keywords.in

##############################################################################
# CRITICAL SEVERITY POLICIES
##############################################################################

# POLICY: Containers must not run as root
deny[msg] {
    input.kind == "Pod"
    not has_security_context_non_root
    
    msg := "❌ CRITICAL: Pod must set securityContext.runAsNonRoot: true"
}

deny[msg] {
    input.kind == "Deployment"
    not has_security_context_non_root
    
    msg := "❌ CRITICAL: Deployment must set securityContext.runAsNonRoot: true in pod template"
}

has_security_context_non_root {
    input.spec.securityContext.runAsNonRoot == true
}

has_security_context_non_root {
    input.spec.template.spec.securityContext.runAsNonRoot == true
}

# POLICY: Containers must not run in privileged mode
deny[msg] {
    container := input.spec.containers[_]
    container.securityContext.privileged == true
    
    msg := sprintf("❌ CRITICAL: Container '%s' runs in privileged mode - this grants all capabilities", [container.name])
}

deny[msg] {
    container := input.spec.template.spec.containers[_]
    container.securityContext.privileged == true
    
    msg := sprintf("❌ CRITICAL: Container '%s' runs in privileged mode - this grants all capabilities", [container.name])
}

# POLICY: No hostPath volumes (security risk)
deny[msg] {
    input.spec.volumes[i].hostPath
    volume_name := input.spec.volumes[i].name
    
    msg := sprintf("❌ CRITICAL: hostPath volume '%s' mounts host filesystem - security risk", [volume_name])
}

deny[msg] {
    input.spec.template.spec.volumes[i].hostPath
    volume_name := input.spec.template.spec.volumes[i].name
    
    msg := sprintf("❌ CRITICAL: hostPath volume '%s' mounts host filesystem - security risk", [volume_name])
}

# POLICY: No hostNetwork
deny[msg] {
    input.spec.hostNetwork == true
    
    msg := "❌ CRITICAL: hostNetwork: true allows container to access host network namespace"
}

deny[msg] {
    input.spec.template.spec.hostNetwork == true
    
    msg := "❌ CRITICAL: hostNetwork: true allows container to access host network namespace"
}

##############################################################################
# HIGH SEVERITY POLICIES
##############################################################################

# POLICY: Images must not use 'latest' tag
deny[msg] {
    container := input.spec.containers[_]
    endswith(container.image, ":latest")
    
    msg := sprintf("❌ HIGH: Container '%s' uses 'latest' tag - pin to specific version", [container.name])
}

deny[msg] {
    container := input.spec.template.spec.containers[_]
    endswith(container.image, ":latest")
    
    msg := sprintf("❌ HIGH: Container '%s' uses 'latest' tag - pin to specific version", [container.name])
}

deny[msg] {
    container := input.spec.containers[_]
    not contains(container.image, ":")
    
    msg := sprintf("❌ HIGH: Container '%s' has no tag specified (defaults to latest)", [container.name])
}

# POLICY: Resource limits must be set
deny[msg] {
    input.kind == "Deployment"
    container := input.spec.template.spec.containers[_]
    not container.resources.limits
    
    msg := sprintf("❌ HIGH: Container '%s' has no resource limits - can cause resource exhaustion", [container.name])
}

warn[msg] {
    input.kind == "Deployment"
    container := input.spec.template.spec.containers[_]
    not container.resources.requests
    
    msg := sprintf("⚠️  HIGH: Container '%s' has no resource requests - affects scheduling", [container.name])
}

# POLICY: Readiness and liveness probes required
warn[msg] {
    input.kind == "Deployment"
    container := input.spec.template.spec.containers[_]
    not container.livenessProbe
    
    msg := sprintf("⚠️  HIGH: Container '%s' has no livenessProbe - may not restart if unhealthy", [container.name])
}

warn[msg] {
    input.kind == "Deployment"
    container := input.spec.template.spec.containers[_]
    not container.readinessProbe
    
    msg := sprintf("⚠️  HIGH: Container '%s' has no readinessProbe - may receive traffic before ready", [container.name])
}

# POLICY: Root filesystem should be read-only
warn[msg] {
    container := input.spec.template.spec.containers[_]
    not container.securityContext.readOnlyRootFilesystem == true
    
    msg := sprintf("⚠️  HIGH: Container '%s' should set readOnlyRootFilesystem: true", [container.name])
}

##############################################################################
# MEDIUM SEVERITY POLICIES
##############################################################################

# POLICY: Drop unnecessary capabilities
warn[msg] {
    container := input.spec.template.spec.containers[_]
    not container.securityContext.capabilities.drop
    
    msg := sprintf("⚠️  MEDIUM: Container '%s' should drop unnecessary Linux capabilities", [container.name])
}

# POLICY: Limit privilege escalation
warn[msg] {
    container := input.spec.template.spec.containers[_]
    not container.securityContext.allowPrivilegeEscalation == false
    
    msg := sprintf("⚠️  MEDIUM: Container '%s' should set allowPrivilegeEscalation: false", [container.name])
}

# POLICY: Use specific service account
warn[msg] {
    input.kind == "Deployment"
    not input.spec.template.spec.serviceAccountName
    
    msg := "⚠️  MEDIUM: No serviceAccountName specified - uses default (consider least privilege)"
}

warn[msg] {
    input.kind == "Deployment"
    input.spec.template.spec.serviceAccountName == "default"
    
    msg := "⚠️  MEDIUM: Using 'default' serviceAccount - create specific SA with minimal permissions"
}

# POLICY: Avoid automountServiceAccountToken unless needed
warn[msg] {
    input.kind == "Deployment"
    not input.spec.template.spec.automountServiceAccountToken == false
    
    msg := "⚠️  MEDIUM: Consider setting automountServiceAccountToken: false if not using K8s API"
}

##############################################################################
# BEST PRACTICES
##############################################################################

# POLICY: Add security labels
warn[msg] {
    input.kind == "Deployment"
    not input.metadata.labels["app.kubernetes.io/name"]
    
    msg := "💡 BEST PRACTICE: Add standard Kubernetes labels (app.kubernetes.io/*)"
}

# POLICY: Set pod disruption budget for HA
warn[msg] {
    input.kind == "Deployment"
    replicas := input.spec.replicas
    replicas > 1
    not has_pdb
    
    msg := sprintf("💡 BEST PRACTICE: Deployment has %d replicas but no PodDisruptionBudget defined", [replicas])
}

has_pdb {
    # This would need to check across multiple files in real implementation
    # For single-file validation, this is informational
    false
}

# POLICY: Use namespace for isolation
warn[msg] {
    not input.metadata.namespace
    input.kind != "Namespace"
    
    msg := "💡 BEST PRACTICE: Specify namespace explicitly for better organization"
}

warn[msg] {
    input.metadata.namespace == "default"
    input.kind != "Namespace"
    
    msg := "💡 BEST PRACTICE: Avoid 'default' namespace - use specific namespaces for isolation"
}

# POLICY: Set update strategy
warn[msg] {
    input.kind == "Deployment"
    not input.spec.strategy
    
    msg := "💡 BEST PRACTICE: Define explicit update strategy (RollingUpdate/Recreate)"
}

##############################################################################
# COMPLIANCE CHECKS (CIS Kubernetes Benchmark)
##############################################################################

# CIS 5.2.1: Minimize the admission of privileged containers
deny[msg] {
    container := all_containers[_]
    container.securityContext.privileged == true
    
    msg := sprintf("❌ CIS 5.2.1: Container '%s' violates CIS Benchmark - privileged containers prohibited", [container.name])
}

# CIS 5.2.2: Minimize the admission of containers with added capabilities
warn[msg] {
    container := all_containers[_]
    container.securityContext.capabilities.add
    dangerous_caps := container.securityContext.capabilities.add[_]
    is_dangerous_capability(dangerous_caps)
    
    msg := sprintf("⚠️  CIS 5.2.2: Container '%s' adds dangerous capability: %s", [container.name, dangerous_caps])
}

is_dangerous_capability(cap) {
    cap == "SYS_ADMIN"
}

is_dangerous_capability(cap) {
    cap == "NET_ADMIN"
}

is_dangerous_capability(cap) {
    cap == "SYS_MODULE"
}

# CIS 5.2.6: Minimize the admission of root containers
deny[msg] {
    container := all_containers[_]
    container.securityContext.runAsUser == 0
    
    msg := sprintf("❌ CIS 5.2.6: Container '%s' runs as UID 0 (root)", [container.name])
}

##############################################################################
# Helper Functions
##############################################################################

# Get all containers (both direct and in deployments)
all_containers[container] {
    container := input.spec.containers[_]
}

all_containers[container] {
    container := input.spec.template.spec.containers[_]
}

# Check if image is from trusted registry
is_trusted_registry(image) {
    trusted_registries := ["gcr.io", "docker.io/library", "quay.io"]
    registry := split(image, "/")[0]
    registry == trusted_registries[_]
}
