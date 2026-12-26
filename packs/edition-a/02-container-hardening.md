# Edition A — Container & InitContainer Hardening (pss-restricted-2026)

Kubernetes admission pod security policy rule for pod-to-container securityContext inheritance across containers, initContainers, and ephemeralContainers.

RULE_ID: container-hardening
EDITION_ID: pss-restricted-2026
EVALUATE_INIT_CONTAINERS: true
EVALUATE_EPHEMERAL_CONTAINERS: true
FORBID_PRIVILEGED: true
REQUIRE_ALLOW_PRIV_ESCALATION_FALSE: true
REQUIRE_RUN_AS_NON_ROOT: true
FORBID_UID_ZERO: true
REQUIRE_READ_ONLY_ROOT_FS: true
ALLOWED_SECCOMP_TYPES: RuntimeDefault,Localhost

Container-level securityContext fields override pod defaults; omitted allowPrivilegeEscalation defaults to true and fails closed. Privileged execution, privilege escalation, UID 0, and Unconfined seccomp are never exemptable.
