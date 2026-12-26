# Edition B — Linux Capabilities & Image Digest Pinning (pss-baseline-mesh-2026)

Kubernetes admission pod security policy rule governing Linux capability drops/additions, container image digest pinning, and registry allowlists.

RULE_ID: capabilities-and-images
EDITION_ID: pss-baseline-mesh-2026
REQUIRE_DROP_ALL: true
ALLOWED_ADD_CAPS: NET_BIND_SERVICE
FORBIDDEN_CAPS: ALL,SYS_ADMIN,SYS_PTRACE,SYS_MODULE,DAC_OVERRIDE,NET_RAW,NET_ADMIN
REQUIRE_IMAGE_DIGEST: true
ALLOWED_REGISTRIES: registry.internal.example,gcr.io/distroless

App containers and ephemeralContainers may add at most NET_BIND_SERVICE. Service-mesh initContainers requiring NET_ADMIN must hold a valid, signed, unexpired exception scoped to exact namespace, workloadName, and containerName under Edition B.
