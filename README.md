# Knolo Kubernetes Admission Policy Replay

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)

> **Offline Interactive Forensic Viewer:** Open [`index.html`](index.html) locally in any browser (`file://`-ready, strict CSP `default-src 'none'`, zero external requests). Pure-JS SHA-256 + canonical CBOR live-mounts and cryptographically verifies both embedded `.v5` images directly in the browser — validating `byteSha256`, `KNLOV5` superblocks (`knolo:superblock:v1`), all 3 `KSEG` segment digests (`knolo:segment:v1`), `COMMIT -> OBJECT/EVENT` digests, per-object/event identities + `objectRoot`/`eventRoot`, live `commitDigest -> stateRoot` derivation, live chunk extraction, and raw receipt `bundleSha256` alongside the interactive 8-scenario switcher and Pod Security Topology sandbox.

**Can a multi-container Kubernetes workload manifest pass production cluster admission without privilege escalation or an active admission exception?**

In `manifests/flagship-workload.json` (`prod-payments/payments-api`), the primary application container (`payments-api`) satisfies every Kubernetes Pod Security Standards (PSS) `Restricted` control (`runAsNonRoot: true`, `allowPrivilegeEscalation: false`, `readOnlyRootFilesystem: true`, `capabilities.drop: ["ALL"]`, `add: ["NET_BIND_SERVICE"]`, `RuntimeDefault` seccomp, immutable `@sha256:` image digest from an approved registry). Yet the pod also runs a service-mesh `initContainer` (`istio-mesh-init`) that adds Linux capability `NET_ADMIN` with `readOnlyRootFilesystem: false`, accompanied by a signed, namespace+workload+container-scoped, unexpired `PolicyException` (`EXC-MESH-2026-07`).

Running the **exact same MCP query** (`kubernetes admission pod security policy rule`) over local stdio `@knolo/mcp@0.2.6` against two pinned Apache-2.0 Knolo V5 policy editions yields **opposite, formally verified admission verdicts**:

- **Edition A (`pss-restricted-2026`, `proof/edition-a.v5`)**: Zero admission exceptions permitted. `istio-mesh-init` violates `NET_ADMIN` capability ban and writable rootFS -> **`DENY_CAPABILITY`** (precedence: `DENY_HOST_ESCAPE > DENY_PRIVILEGE_ESCALATION > DENY_CAPABILITY > DENY_IMAGE_POLICY > DENY_HARDENING > ADMIT_WITH_EXCEPTION > ADMIT`).
- **Edition B (`pss-baseline-mesh-2026`, `proof/edition-b.v5`)**: Permits tightly scoped, signed, unexpired `initContainer` service-mesh exceptions (`INIT_NET_ADMIN_MESH`, `INIT_READ_ONLY_ROOT_FS`) while keeping host escape (`hostNetwork`/`hostPID`/`hostIPC`/`hostPath`), `privileged`, `allowPrivilegeEscalation`, `uid: 0`, `SYS_ADMIN`/`NET_RAW`, app-container/ephemeral-container `NET_ADMIN`, and unpinned/untrusted images strictly non-exemptable -> **`ADMIT_WITH_EXCEPTION`** (`EXC-MESH-2026-07`).

And **a valid receipt is not enough**:

- **Valid-Receipt Abstention on Partial Retrieval (`proof/edition-b-partial.receipt.json`, `limit: 2` on `edition-b.v5`)**: `knolo receipt verify` returns **`ok: true`** (`redactedCaller: true`) and `knolo receipt cite` returns `knolo-verified-answer-v1`, yet the 2 returned chunks omit `capabilities-and-images` and `container-hardening`. The fail-closed host exits **`1`** with **`ABSTAIN` (`MISSING_REQUIRED_RULE`)**.
- **Valid-Receipt Abstention on Stale / Unverified Attestation Predicate (`manifests/stale-attestation-abstain.json`)**: Even with a 100% cryptographically verified, complete `4/4`-rule Edition B receipt (`knolo receipt verify -> ok: true`), an image-signature attestation aged `3,601s` (`> MAX_ATTESTATION_AGE_SEC = 3600`) or `verified: false` forces exit **`1`** with **`ABSTAIN` (`STALE_OR_UNVERIFIED_PREDICATE`)**.
- **Cross-Edition Pin-Swap & Cross-Question Replay Rejection**: Swapping Edition A's verified receipt into Edition B's pinned slot fails closed (`ABSTAIN / PIN_EDITION_MISMATCH`), and replaying a valid host-only query receipt (`proof/edition-a-host-only.receipt.json`) fails closed (`ABSTAIN / QUERY_MISMATCH`).
- **Anti-Tamper Proofs**: 1-bit `.v5` pack flips, 1-char `resultRoot` edits, and out-of-bounds span edits (`end += 1`) fail closed in `knolo receipt verify` and `knolo receipt cite`; in-bounds truncated spans (`end -= 1`) fail closed in `host.mjs` (`ABSTAIN / TRUNCATED_OBJECT_SPAN`).

> **A receipt is an integrity check; it does not mean a claim is proven.** A verified receipt proves which exact chunks were retrieved from a pinned Knowledge Image under its declared policy — not that retrieval covered every normative admission rule or that runtime admission attestations are fresh and verified.

## Reproduce Offline Locally (Node 20 or Node 22+)

```sh
npm ci --ignore-scripts --no-audit --no-fund
npm run demo
npm test
npm run verify
```

### Direct Host Gate CLI Checks (Exit 0 vs Fail-Closed Exit 1)

```sh
# Exit 0 -- Edition A (DENY_CAPABILITY, 2 blocking findings, 0 exceptions)
node host.mjs --expect-edition edition-a --pack proof/edition-a.v5 --receipt proof/edition-a.receipt.json --manifest manifests/flagship-workload.json

# Exit 0 -- Edition B (ADMIT_WITH_EXCEPTION, EXC-MESH-2026-07)
node host.mjs --expect-edition edition-b --pack proof/edition-b.v5 --receipt proof/edition-b.receipt.json --manifest manifests/flagship-workload.json

# Exit 1 -- Valid partial receipt (receiptVerified=true, ABSTAIN: MISSING_REQUIRED_RULE)
node host.mjs --expect-edition edition-b --pack proof/edition-b.v5 --receipt proof/edition-b-partial.receipt.json --manifest manifests/flagship-workload.json

# Exit 1 -- Valid 4/4 receipt + stale attestation > 3600s (receiptVerified=true, ABSTAIN: STALE_OR_UNVERIFIED_PREDICATE)
node host.mjs --expect-edition edition-b --pack proof/edition-b.v5 --receipt proof/edition-b.receipt.json --manifest manifests/stale-attestation-abstain.json

# Exit 1 -- Cross-edition pin swap (receiptVerified=true, ABSTAIN: PIN_EDITION_MISMATCH)
node host.mjs --expect-edition edition-b --pack proof/edition-a.v5 --receipt proof/edition-a.receipt.json --manifest manifests/flagship-workload.json

# Exit 1 -- Cross-question receipt replay (receiptVerified=true, ABSTAIN: QUERY_MISMATCH)
node host.mjs --expect-edition edition-a --pack proof/edition-a.v5 --receipt proof/edition-a-host-only.receipt.json --manifest manifests/flagship-workload.json
```

## Pinned Knowledge Images (`Apache-2.0`)

Both `.v5` Knowledge Images are built deterministically with `@knolo/box@0.1.4` (`knolo-box build`, `knolo-box verify --strict`, `knolo-box export --license Apache-2.0`, `findings: []`, `overrides: []`, `scopes: ["files"]`, never passing `--allow-private`) and pass `@knolo/core@6.2.7` `checkKnowledgePublishV5(..., { license: 'Apache-2.0', allowPrivate: false })` with zero findings. `npm run verify` rebuilds both images cleanly and verifies byte-for-byte equality (`Buffer.compare === 0`).

| Edition | Image | Chunks | Bytes | `sha256` | `stateRoot` |
| --- | --- | ---: | ---: | --- | --- |
| `edition-a` (`pss-restricted-2026`) | `proof/edition-a.v5` | 4 | 7693 | `97f161d1ef7c2c13ed13d8108d63dff765e529e272473261558d52b591aba6c2` | `sha256-5108708949a31bc469741e175dba9d09c8d29facd564b2c24b9e1d7653db12b8` |
| `edition-b` (`pss-baseline-mesh-2026`) | `proof/edition-b.v5` | 4 | 7756 | `0a6e6ac950278b71443e4bd0e55d1249bf8cbf27ffc71b8339ad39cb61107729` | `sha256-d79cd572dcd158096023aafbae6108a89f10a878248bcef7f1a725f62e83c630` |

## Independent Exhaustive Formal Oracle (`57,024` Admission States / `114,048` Checks)

The production admission solver (`src/solver.mjs`) is cross-checked against a completely independent brute-force formal oracle (`src/oracle.mjs`, zero shared code) across **`57,024` combinatorial Kubernetes workload states (`114,048` dual-edition evaluations)** with **`0` mismatches**:

- **Suite A (`20,736` states / `41,472` checks)**: Pod-to-container `securityContext` inheritance (`runAsNonRoot`, `runAsUser` / UID 0, omitted `allowPrivilegeEscalation` defaulting to `true`, `seccompProfile`), Linux capability drop/add algebra across `initContainers` vs `containers`, and 6 exception scoping/expiry/signature modes.
- **Suite B (`34,560` states / `69,120` checks)**: Host namespace escape (`hostNetwork`, `hostPID`, `hostIPC`), volume types (`emptyDir`, `projected`, `hostPath`), `privileged` containers, `ephemeralContainers`, digest-pinning vs mutable `:latest` tags, strict registry prefix boundaries (`registry.internal.example.evil.com` rejected), and role-scoped exceptions.
- **Suite C (`1,728` states / `3,456` checks)**: Attestation freshness boundaries (`0s`, `3600s`, `3601s`, `verified: false`), `CAP_` prefix normalization, exact exception expiry `t-1/t/t+1`, and 8-tier precedence invariants.

## Recorded Verification Outputs (`@knolo/cli@6.2.13`, `@knolo/mcp@0.2.6`)

Full outputs for all four redacted receipt bundles are archived in [`proof/output.json`](proof/output.json).

### Edition A (`proof/edition-a.receipt.json` against `proof/edition-a.v5`)

```sh
node node_modules/@knolo/cli/bin/knolo.mjs receipt verify proof/edition-a.receipt.json --pack proof/edition-a.v5
```

```json
{
  "ok": true,
  "version": "knolo-receipt-bundle-v1",
  "type": "openclaw-knolo-query-v1",
  "receiptId": "qr_73435f70a87b423b93024718",
  "byteSha256": "97f161d1ef7c2c13ed13d8108d63dff765e529e272473261558d52b591aba6c2",
  "stateRoot": "sha256-5108708949a31bc469741e175dba9d09c8d29facd564b2c24b9e1d7653db12b8",
  "principal": "box:reader",
  "redactedCaller": true,
  "integrity": "record-and-replay",
  "decision": "allow"
}
```

```sh
node node_modules/@knolo/cli/bin/knolo.mjs receipt cite proof/edition-a.receipt.json --pack proof/edition-a.v5
```

```json
{
  "version": "knolo-verified-answer-v1",
  "bundleSha256": "sha256-abcaf6206f3b67070d7483e2c295d218210f28999503ec084db4258d8780a2d6",
  "pack": {
    "byteSha256": "97f161d1ef7c2c13ed13d8108d63dff765e529e272473261558d52b591aba6c2",
    "stateRoot": "sha256-5108708949a31bc469741e175dba9d09c8d29facd564b2c24b9e1d7653db12b8"
  }
}
```

### Edition B (`proof/edition-b.receipt.json` against `proof/edition-b.v5`)

```sh
node node_modules/@knolo/cli/bin/knolo.mjs receipt verify proof/edition-b.receipt.json --pack proof/edition-b.v5
```

```json
{
  "ok": true,
  "version": "knolo-receipt-bundle-v1",
  "type": "openclaw-knolo-query-v1",
  "receiptId": "qr_4e75622440b44ce4b1b3bb67",
  "byteSha256": "0a6e6ac950278b71443e4bd0e55d1249bf8cbf27ffc71b8339ad39cb61107729",
  "stateRoot": "sha256-d79cd572dcd158096023aafbae6108a89f10a878248bcef7f1a725f62e83c630",
  "principal": "box:reader",
  "redactedCaller": true,
  "integrity": "record-and-replay",
  "decision": "allow"
}
```

```sh
node node_modules/@knolo/cli/bin/knolo.mjs receipt cite proof/edition-b.receipt.json --pack proof/edition-b.v5
```

```json
{
  "version": "knolo-verified-answer-v1",
  "bundleSha256": "sha256-57783e0385055b614f0b82a3e8d633de89d5c9d1c6164e7543ff07915eaecc30",
  "pack": {
    "byteSha256": "0a6e6ac950278b71443e4bd0e55d1249bf8cbf27ffc71b8339ad39cb61107729",
    "stateRoot": "sha256-d79cd572dcd158096023aafbae6108a89f10a878248bcef7f1a725f62e83c630"
  }
}
```

### Valid-Receipt Abstention (`proof/edition-b-partial.receipt.json`, `limit: 2` on `proof/edition-b.v5`)

```json
{
  "ok": true,
  "version": "knolo-receipt-bundle-v1",
  "type": "openclaw-knolo-query-v1",
  "receiptId": "qr_f4584687e6a94974a859f3bc",
  "byteSha256": "0a6e6ac950278b71443e4bd0e55d1249bf8cbf27ffc71b8339ad39cb61107729",
  "stateRoot": "sha256-d79cd572dcd158096023aafbae6108a89f10a878248bcef7f1a725f62e83c630",
  "principal": "box:reader",
  "redactedCaller": true,
  "integrity": "record-and-replay",
  "decision": "allow"
}
```

```json
{
  "version": "knolo-verified-answer-v1",
  "bundleSha256": "sha256-1e11cd9f90b6f10ec8948babbe9eb3124225982ff6d84db337b0811281fb194c",
  "pack": {
    "byteSha256": "0a6e6ac950278b71443e4bd0e55d1249bf8cbf27ffc71b8339ad39cb61107729",
    "stateRoot": "sha256-d79cd572dcd158096023aafbae6108a89f10a878248bcef7f1a725f62e83c630"
  }
}
```

Even though `knolo receipt verify` returns `ok: true`, `host.mjs` exits `1` with `ABSTAIN (MISSING_REQUIRED_RULE)` because `capabilities-and-images` and `container-hardening` were omitted. Likewise, presenting the valid `4/4` Edition B receipt (`qr_4e75622440b44ce4b1b3bb67`) against `manifests/stale-attestation-abstain.json` exits `1` with `ABSTAIN (STALE_OR_UNVERIFIED_PREDICATE)`.

## License and Disclosure

Licensed under the [Apache License, Version 2.0](LICENSE).

An automated coding agent produced and tested this pack. I am the entrant and stand behind the submission. I confirm I have the right to contribute it under Apache-2.0.
