# Edition A — Host Namespace & Volume Isolation (pss-restricted-2026)

Kubernetes admission pod security policy rule enforcing host namespace escape volume mount isolation.
Every kubernetes admission pod security policy rule evaluation forbids hostNetwork, hostPID, hostIPC, and hostPath mounts across production namespaces.

RULE_ID: host-and-volumes
EDITION_ID: pss-restricted-2026
FORBID_HOST_NETWORK: true
FORBID_HOST_PID: true
FORBID_HOST_IPC: true
FORBID_HOST_PATH: true
ALLOWED_VOLUME_TYPES: configMap,csi,downwardAPI,emptyDir,ephemeral,persistentVolumeClaim,projected,secret

Host namespace sharing and hostPath mounts are strictly non-exemptable under every edition. Inspecting only host namespace escape volume mount isolation is never sufficient to admit a workload without also verifying container hardening, capability algebra, and admission exception rules.
