package main

# Kubernetes security policies for OPA Conftest
deny contains msg if {
    input.kind in {"Deployment", "DaemonSet", "StatefulSet", "Job"}
    container := input.spec.template.spec.containers[_]
    container.securityContext.privileged == true
    msg := sprintf("Container '%s' runs in privileged mode", [container.name])
}

deny contains msg if {
    input.kind == "Pod"
    container := input.spec.containers[_]
    container.securityContext.privileged == true
    msg := sprintf("Pod container '%s' runs in privileged mode", [container.name])
}

deny contains msg if {
    input.kind in {"Deployment", "DaemonSet", "StatefulSet"}
    container := input.spec.template.spec.containers[_]
    endswith(container.image, ":latest")
    msg := sprintf("Container '%s' uses mutable ':latest' tag (%s)", [container.name, container.image])
}

deny contains msg if {
    input.kind in {"Deployment", "DaemonSet", "StatefulSet"}
    input.spec.template.spec.hostNetwork == true
    msg := sprintf("Workload '%s' enables hostNetwork", [input.metadata.name])
}

# Docker Compose policies
deny contains msg if {
    some svc_name, svc in input.services
    svc.privileged == true
    msg := sprintf("Compose service '%s' sets privileged: true", [svc_name])
}
