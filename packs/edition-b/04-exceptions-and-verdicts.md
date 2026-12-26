# Edition B — Scoped Service-Mesh Exceptions & Verdict Precedence (pss-baseline-mesh-2026)

Kubernetes admission pod security policy rule permitting tightly scoped initContainer service-mesh exceptions while enforcing strict attestation freshness and fail-closed verdicts.
Every kubernetes admission pod security policy rule host must abstain when required rules are absent or runtime attestation predicates are stale or unverified.

RULE_ID: exceptions-and-verdicts
EDITION_ID: pss-baseline-mesh-2026
ALLOW_ADMISSION_EXCEPTIONS: true
EXEMPTABLE_CONTROLS: INIT_NET_ADMIN_MESH,INIT_READ_ONLY_ROOT_FS
REQUIRE_UNEXPIRED_EXCEPTION: true
MAX_ATTESTATION_AGE_SEC: 3600
VERDICT_SET: ADMIT,ADMIT_WITH_EXCEPTION,DENY_HOST_ESCAPE,DENY_PRIVILEGE_ESCALATION,DENY_CAPABILITY,DENY_IMAGE_POLICY,DENY_HARDENING,ABSTAIN

Precedence: DENY_HOST_ESCAPE > DENY_PRIVILEGE_ESCALATION > DENY_CAPABILITY > DENY_IMAGE_POLICY > DENY_HARDENING > ADMIT_WITH_EXCEPTION > ADMIT. A receipt is an integrity check; it does not mean a claim is proven.
