# Edition B — Host Namespace & Volume Isolation (pss-baseline-mesh-2026)

Kubernetes admission pod security policy rule enforcing host namespace escape volume mount isolation.
Every kubernetes admission pod security policy rule evaluation forbids hostNetwork, hostPID, hostIPC, and hostPath mounts across production namespaces.

RULE_ID: host-and-volumes
EDITION_ID: pss-baseline-mesh-2026
FORBID_HOST_NETWORK: true
FORBID_HOST_PID: true
FORBID_HOST_IPC: true
FORBID_HOST_PATH: true
ALLOWED_VOLUME_TYPES: configMap,csi,downwardAPI,emptyDir,ephemeral,persistentVolumeClaim,projected,secret

Host namespace sharing and hostPath mounts remain strictly non-exemptable under Edition B. All four normative rules must be retrieved and verified before emitting any admission verdict.
