# Edition A — Zero Exceptions, Attestation Freshness & Verdict Precedence (pss-restricted-2026)

Kubernetes admission pod security policy rule for admission exceptions, attestation freshness predicates, and fail-closed verdicts.
Every kubernetes admission pod security policy rule host must abstain when required rules are absent or runtime attestation predicates are stale or unverified.

RULE_ID: exceptions-and-verdicts
EDITION_ID: pss-restricted-2026
ALLOW_ADMISSION_EXCEPTIONS: false
EXEMPTABLE_CONTROLS: NONE
REQUIRE_UNEXPIRED_EXCEPTION: true
MAX_ATTESTATION_AGE_SEC: 3600
VERDICT_SET: ADMIT,ADMIT_WITH_EXCEPTION,DENY_HOST_ESCAPE,DENY_PRIVILEGE_ESCALATION,DENY_CAPABILITY,DENY_IMAGE_POLICY,DENY_HARDENING,ABSTAIN

Precedence: DENY_HOST_ESCAPE > DENY_PRIVILEGE_ESCALATION > DENY_CAPABILITY > DENY_IMAGE_POLICY > DENY_HARDENING > ADMIT_WITH_EXCEPTION > ADMIT. A receipt is an integrity check; it does not mean a claim is proven.
