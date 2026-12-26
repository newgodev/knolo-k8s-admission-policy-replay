// Exhaustive 57,024-state formal oracle verification (114,048 dual-edition checks),
// canonical K8s workload tests, inheritance & capability normalization proofs,
// stale/unverified attestation abstention, and adversarial receipt-guard tests.
// Apache-2.0.
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { oracleEvaluateWorkloadManifest } from './src/oracle.mjs';
import {
  CANONICAL_QUERY,
  CROSS_QUESTION_QUERY,
  extractRulesFromReceipt,
  parseRuleChunk,
} from './src/rules.mjs';
import { evaluateWorkloadManifest } from './src/solver.mjs';

const ROOT_DIR = path.dirname(fileURLToPath(import.meta.url));
const PROOF_DIR = path.join(ROOT_DIR, 'proof');
const MANIFESTS_DIR = path.join(ROOT_DIR, 'manifests');
const D1 = 'sha256:' + 'a'.repeat(64);
const EPOCH = 1796083200;

export const RULES_EDITION_A = Object.freeze({
  editionId: 'pss-restricted-2026',
  forbidHostNetwork: true,
  forbidHostPID: true,
  forbidHostIPC: true,
  forbidHostPath: true,
  allowedVolumeTypes: ['configMap', 'csi', 'downwardAPI', 'emptyDir', 'ephemeral', 'persistentVolumeClaim', 'projected', 'secret'],
  evaluateInitContainers: true,
  evaluateEphemeralContainers: true,
  forbidPrivileged: true,
  requireAllowPrivEscalationFalse: true,
  requireRunAsNonRoot: true,
  forbidUidZero: true,
  requireReadOnlyRootFs: true,
  allowedSeccompTypes: ['RuntimeDefault', 'Localhost'],
  requireDropAll: true,
  allowedAddCaps: ['NET_BIND_SERVICE'],
  forbiddenCaps: ['ALL', 'SYS_ADMIN', 'SYS_PTRACE', 'SYS_MODULE', 'DAC_OVERRIDE', 'NET_RAW', 'NET_ADMIN'],
  requireImageDigest: true,
  allowedRegistries: ['registry.internal.example', 'gcr.io/distroless'],
  allowAdmissionExceptions: false,
  exemptableControls: [],
  requireUnexpiredException: true,
  maxAttestationAgeSec: 3600,
});

export const RULES_EDITION_B = Object.freeze({
  ...RULES_EDITION_A,
  editionId: 'pss-baseline-mesh-2026',
  allowAdmissionExceptions: true,
  exemptableControls: ['INIT_NET_ADMIN_MESH', 'INIT_READ_ONLY_ROOT_FS'],
});

function assertSolverMatchesOracle(manifest, rules, label) {
  const sol = evaluateWorkloadManifest(manifest, rules);
  const ora = oracleEvaluateWorkloadManifest(manifest, rules);
  assert.equal(sol.verdict, ora.verdict, `${label}: verdict mismatch (${sol.verdict} vs ${ora.verdict})`);
  assert.equal(sol.reason, ora.reason, `${label}: reason mismatch`);
  assert.equal(sol.admitted, ora.admitted, `${label}: admitted mismatch`);
  assert.equal(sol.blockingCount, ora.blockingCount, `${label}: blockingCount mismatch`);
  assert.deepEqual(sol.counts, ora.counts, `${label}: counts mismatch`);
  assert.deepEqual(sol.appliedExceptionIds, ora.appliedExceptionIds, `${label}: appliedExceptionIds mismatch`);
  return sol;
}

test('All 6 canonical Kubernetes workload manifests match expected Edition A/B verdicts and agree 100% with independent oracle', async () => {
  const cases = [
    { file: 'flagship-workload.json', a: 'DENY_CAPABILITY', b: 'ADMIT_WITH_EXCEPTION' },
    { file: 'clean-restricted.json', a: 'ADMIT', b: 'ADMIT' },
    { file: 'stale-attestation-abstain.json', a: 'ABSTAIN', b: 'ABSTAIN' },
    { file: 'host-escape-blocked.json', a: 'DENY_HOST_ESCAPE', b: 'DENY_HOST_ESCAPE' },
    { file: 'ephemeral-priv-blocked.json', a: 'DENY_PRIVILEGE_ESCALATION', b: 'DENY_PRIVILEGE_ESCALATION' },
    { file: 'unpinned-image-blocked.json', a: 'DENY_IMAGE_POLICY', b: 'DENY_IMAGE_POLICY' },
  ];
  for (const tc of cases) {
    const manifest = JSON.parse(await readFile(path.join(MANIFESTS_DIR, tc.file), 'utf8'));
    const solA = assertSolverMatchesOracle(manifest, RULES_EDITION_A, `${tc.file}[A]`);
    const solB = assertSolverMatchesOracle(manifest, RULES_EDITION_B, `${tc.file}[B]`);
    assert.equal(solA.verdict, tc.a, `${tc.file}: Edition A verdict mismatch`);
    assert.equal(solB.verdict, tc.b, `${tc.file}: Edition B verdict mismatch`);
  }
});

test('Exhaustive Suite A (20,736 states / 41,472 dual-edition checks): Pod->Container inheritance, capability algebra & exception scope matrix match oracle with 0 mismatches', () => {
  let states = 0;
  let divergent = 0;
  const img = `registry.internal.example/svc/app@${D1}`;

  for (const podNonRoot of [true, false]) {
    for (const podUid of [0, 10001]) {
      for (const initPrivEsc of [undefined, false, true]) {
        for (const initDropAll of [true, false]) {
          for (const initAddCap of ['NONE', 'NET_BIND_SERVICE', 'NET_ADMIN', 'SYS_ADMIN']) {
            for (const initRoFs of [true, false]) {
              for (const appAddCap of ['NONE', 'NET_BIND_SERVICE', 'NET_ADMIN']) {
                for (const appRoFs of [true, false]) {
                  for (const seccomp of ['RuntimeDefault', 'Localhost', 'Unconfined']) {
                    for (const excMode of ['none', 'valid-init', 'expired', 'wrong-container', 'wrong-ns', 'unsigned']) {
                      const exceptions = [];
                      if (excMode !== 'none') {
                        exceptions.push({
                          id: 'EXC-1',
                          namespace: excMode === 'wrong-ns' ? 'other-ns' : 'prod-payments',
                          workloadName: 'api',
                          containerName: excMode === 'wrong-container' ? 'app' : 'mesh-init',
                          containerRole: 'init',
                          controls: ['INIT_NET_ADMIN_MESH', 'INIT_READ_ONLY_ROOT_FS'],
                          signed: excMode !== 'unsigned',
                          expiresAtEpoch: excMode === 'expired' ? EPOCH - 1 : EPOCH + 600,
                        });
                      }

                      const initC = {
                        name: 'mesh-init',
                        image: img,
                        privileged: false,
                        readOnlyRootFilesystem: initRoFs,
                        capabilities: { drop: initDropAll ? ['ALL'] : ['NET_RAW'], add: initAddCap === 'NONE' ? [] : [initAddCap] },
                      };
                      if (initPrivEsc !== undefined) initC.allowPrivilegeEscalation = initPrivEsc;

                      const manifest = {
                        workloadId: `a-${states}`,
                        namespace: 'prod-payments',
                        workloadName: 'api',
                        admissionEpoch: EPOCH,
                        attestation: { verified: true, issuedAtEpoch: EPOCH - 60 },
                        podSecurityContext: { runAsNonRoot: podNonRoot, runAsUser: podUid, seccompProfile: seccomp },
                        hostNetwork: false, hostPID: false, hostIPC: false,
                        volumes: [{ name: 'v', type: 'emptyDir' }],
                        initContainers: [initC],
                        containers: [{
                          name: 'app',
                          image: img,
                          privileged: false,
                          allowPrivilegeEscalation: false,
                          readOnlyRootFilesystem: appRoFs,
                          capabilities: { drop: ['ALL'], add: appAddCap === 'NONE' ? [] : [appAddCap] },
                        }],
                        ephemeralContainers: [],
                        exceptions,
                      };

                      const sA = assertSolverMatchesOracle(manifest, RULES_EDITION_A, `A[${states}].A`);
                      const sB = assertSolverMatchesOracle(manifest, RULES_EDITION_B, `A[${states}].B`);
                      if (sA.verdict !== sB.verdict) divergent++;
                      states++;
                    }
                  }
                }
              }
            }
          }
        }
      }
    }
  }

  assert.equal(states, 20_736);
  assert.ok(divergent > 0, 'Suite A must exhibit Edition A vs Edition B divergence');
});

test('Exhaustive Suite B (34,560 states / 69,120 dual-edition checks): Host escape, volume types, ephemeralContainers, registries & digests match oracle with 0 mismatches', () => {
  let states = 0;
  const imgMap = {
    'pinned-internal': `registry.internal.example/svc/a@${D1}`,
    'pinned-distroless': `gcr.io/distroless/static@${D1}`,
    'tag-latest': 'registry.internal.example/svc/a:latest',
    'untrusted-reg': `registry.internal.example.evil.com/svc/a@${D1}`,
  };

  for (const hostFlag of ['none', 'hostNetwork', 'hostPID', 'hostIPC']) {
    for (const volType of ['emptyDir', 'projected', 'hostPath']) {
      for (const appPriv of [false, true]) {
        for (const ephemMode of ['none', 'clean', 'net_admin', 'privileged']) {
          for (const imgKey of ['pinned-internal', 'pinned-distroless', 'tag-latest', 'untrusted-reg']) {
            for (const initCap of ['NONE', 'NET_ADMIN', 'NET_RAW']) {
              for (const excState of ['none', 'valid-init', 'wrong-role-app', 'expired', 'unsigned']) {
                for (const uidZero of [false, true]) {
                  for (const seccomp of ['RuntimeDefault', 'Localhost', 'Unconfined']) {
                    const exceptions = excState === 'none' ? [] : [{
                      id: 'EXC-B',
                      namespace: 'prod-core',
                      workloadName: 'svc',
                      containerName: 'init-c',
                      containerRole: excState === 'wrong-role-app' ? 'app' : 'init',
                      controls: ['INIT_NET_ADMIN_MESH', 'INIT_READ_ONLY_ROOT_FS'],
                      signed: excState !== 'unsigned',
                      expiresAtEpoch: excState === 'expired' ? EPOCH - 1 : EPOCH,
                    }];

                    const ephem = ephemMode === 'none' ? [] : [{
                      name: 'dbg',
                      image: imgMap['pinned-internal'],
                      privileged: ephemMode === 'privileged',
                      allowPrivilegeEscalation: false,
                      readOnlyRootFilesystem: true,
                      capabilities: { drop: ['ALL'], add: ephemMode === 'net_admin' ? ['NET_ADMIN'] : [] },
                    }];

                    const manifest = {
                      workloadId: `b-${states}`,
                      namespace: 'prod-core',
                      workloadName: 'svc',
                      admissionEpoch: EPOCH,
                      attestation: { verified: true, issuedAtEpoch: EPOCH - 10 },
                      podSecurityContext: { runAsNonRoot: true, runAsUser: uidZero ? 0 : 1000, seccompProfile: seccomp },
                      hostNetwork: hostFlag === 'hostNetwork',
                      hostPID: hostFlag === 'hostPID',
                      hostIPC: hostFlag === 'hostIPC',
                      volumes: [{ name: 'v', type: volType }],
                      initContainers: [{
                        name: 'init-c',
                        image: imgMap['pinned-internal'],
                        privileged: false,
                        allowPrivilegeEscalation: false,
                        readOnlyRootFilesystem: true,
                        capabilities: { drop: ['ALL'], add: initCap === 'NONE' ? [] : [initCap] },
                      }],
                      containers: [{
                        name: 'main-c',
                        image: imgMap[imgKey],
                        privileged: appPriv,
                        allowPrivilegeEscalation: false,
                        readOnlyRootFilesystem: true,
                        capabilities: { drop: ['ALL'], add: [] },
                      }],
                      ephemeralContainers: ephem,
                      exceptions,
                    };

                    assertSolverMatchesOracle(manifest, RULES_EDITION_A, `B[${states}].A`);
                    assertSolverMatchesOracle(manifest, RULES_EDITION_B, `B[${states}].B`);
                    states++;
                  }
                }
              }
            }
          }
        }
      }
    }
  }

  assert.equal(states, 34_560);
});

test('Exhaustive Suite C (1,728 states / 3,456 dual-edition checks): Attestation freshness boundaries, expiry t-1/t/t+1 & precedence lattice match oracle with 0 mismatches', () => {
  let states = 0;
  const goodImg = `registry.internal.example/svc/w@${D1}`;

  for (const hostPath of [false, true]) {
    for (const priv of [false, true]) {
      for (const cap of ['NONE', 'CAP_NET_ADMIN', 'SYS_ADMIN']) {
        for (const unpinned of [false, true]) {
          for (const roFs of [true, false]) {
            for (const expDelta of [-1, 0, 1]) {
              for (const attVerified of [true, false]) {
                for (const attAge of [0, 3600, 3601]) {
                  for (const targetRole of ['init', 'app']) {
                    const targetC = {
                      name: 'target-c',
                      image: unpinned ? 'registry.internal.example/svc/w:v1' : goodImg,
                      privileged: priv,
                      allowPrivilegeEscalation: false,
                      readOnlyRootFilesystem: roFs,
                      capabilities: { drop: ['ALL'], add: cap === 'NONE' ? [] : [cap] },
                    };
                    const cleanC = {
                      name: 'clean-c',
                      image: goodImg,
                      privileged: false,
                      allowPrivilegeEscalation: false,
                      readOnlyRootFilesystem: true,
                      capabilities: { drop: ['ALL'], add: [] },
                    };

                    const manifest = {
                      workloadId: `c-${states}`,
                      namespace: 'prod',
                      workloadName: 'w',
                      admissionEpoch: EPOCH,
                      attestation: { verified: attVerified, issuedAtEpoch: EPOCH - attAge },
                      podSecurityContext: { runAsNonRoot: true, runAsUser: 1000, seccompProfile: 'RuntimeDefault' },
                      hostNetwork: false, hostPID: false, hostIPC: false,
                      volumes: [{ name: 'v', type: hostPath ? 'hostPath' : 'emptyDir' }],
                      initContainers: targetRole === 'init' ? [targetC] : [],
                      containers: targetRole === 'app' ? [targetC] : [cleanC],
                      ephemeralContainers: [],
                      exceptions: [{
                        id: 'EXC-C',
                        namespace: 'prod',
                        workloadName: 'w',
                        containerName: 'target-c',
                        containerRole: targetRole,
                        controls: ['INIT_NET_ADMIN_MESH', 'INIT_READ_ONLY_ROOT_FS'],
                        signed: true,
                        expiresAtEpoch: EPOCH + expDelta,
                      }],
                    };

                    const sA = assertSolverMatchesOracle(manifest, RULES_EDITION_A, `C[${states}].A`);
                    const sB = assertSolverMatchesOracle(manifest, RULES_EDITION_B, `C[${states}].B`);

                    // Invariants: stale or unverified attestation ALWAYS yields ABSTAIN
                    if (!attVerified || attAge > 3600) {
                      assert.equal(sA.verdict, 'ABSTAIN');
                      assert.equal(sB.verdict, 'ABSTAIN');
                    } else if (hostPath) {
                      assert.equal(sA.verdict, 'DENY_HOST_ESCAPE');
                      assert.equal(sB.verdict, 'DENY_HOST_ESCAPE');
                    } else if (targetRole === 'app' && cap === 'CAP_NET_ADMIN') {
                      // App-container NET_ADMIN is NEVER exemptable even under Edition B
                      assert.equal(sB.admitted, false);
                    }
                    states++;
                  }
                }
              }
            }
          }
        }
      }
    }
  }

  assert.equal(states, 1_728);
});

test('Parser, solver, and receipt extractor fail closed on prototype keys, malformed inputs, future attestations, and adversarial receipt mutations', async () => {
  const protoManifest = {
    workloadId: 'proto-safe',
    namespace: '__proto__',
    workloadName: 'constructor',
    admissionEpoch: EPOCH,
    attestation: { verified: true, issuedAtEpoch: EPOCH - 5 },
    podSecurityContext: { runAsNonRoot: true, runAsUser: 1000, seccompProfile: 'RuntimeDefault' },
    hostNetwork: false, hostPID: false, hostIPC: false,
    volumes: [{ name: 'toString', type: 'emptyDir' }],
    initContainers: [{ name: '__proto__', image: `registry.internal.example/p/a@${D1}`, privileged: false, allowPrivilegeEscalation: false, readOnlyRootFilesystem: true, capabilities: { drop: ['ALL'], add: [] } }],
    containers: [{ name: 'constructor', image: `registry.internal.example/p/b@${D1}`, privileged: false, allowPrivilegeEscalation: false, readOnlyRootFilesystem: true, capabilities: { drop: ['ALL'], add: [] } }],
    ephemeralContainers: [],
    exceptions: [],
  };
  assert.equal(assertSolverMatchesOracle(protoManifest, RULES_EDITION_A, 'proto').verdict, 'ADMIT');

  // Future attestation fails closed as ABSTAIN
  const futureAtt = { ...protoManifest, attestation: { verified: true, issuedAtEpoch: EPOCH + 1 } };
  assert.equal(assertSolverMatchesOracle(futureAtt, RULES_EDITION_B, 'future-att').verdict, 'ABSTAIN');

  assert.throws(() => parseRuleChunk(''), /non-empty string/);
  assert.throws(() => parseRuleChunk('RULE_ID: x\nRULE_ID: y\nEDITION_ID: z'), /Duplicate directive/);
  assert.throws(() => evaluateWorkloadManifest({ ...protoManifest, containers: [] }, RULES_EDITION_A), /non-empty array/);

  const [packA, packB, bundleARaw, bundleBPartialRaw, bundleAHostRaw, pins] = await Promise.all([
    readFile(path.join(PROOF_DIR, 'edition-a.v5')),
    readFile(path.join(PROOF_DIR, 'edition-b.v5')),
    readFile(path.join(PROOF_DIR, 'edition-a.receipt.json'), 'utf8'),
    readFile(path.join(PROOF_DIR, 'edition-b-partial.receipt.json'), 'utf8'),
    readFile(path.join(PROOF_DIR, 'edition-a-host-only.receipt.json'), 'utf8'),
    readFile(path.join(PROOF_DIR, 'pins.json'), 'utf8').then(JSON.parse),
  ]);

  const bundleA = JSON.parse(bundleARaw);
  const bundleBPartial = JSON.parse(bundleBPartialRaw);
  const bundleAHost = JSON.parse(bundleAHostRaw);

  const okA = extractRulesFromReceipt({
    bundle: bundleA,
    packBytes: packA,
    expectedPin: { edition: 'edition-a', sha256: pins.editions['edition-a'].sha256, stateRoot: pins.editions['edition-a'].stateRoot },
    expectedQuery: CANONICAL_QUERY,
  });
  assert.equal(okA.ok, true);
  assert.equal(okA.retrievedRuleIds.length, 4);

  const partial = extractRulesFromReceipt({ bundle: bundleBPartial, packBytes: packB, expectedQuery: CANONICAL_QUERY });
  assert.equal(partial.ok, false);
  assert.equal(partial.reason, 'MISSING_REQUIRED_RULE');

  const crossQ = extractRulesFromReceipt({ bundle: bundleAHost, packBytes: packA, expectedQuery: CANONICAL_QUERY });
  assert.equal(crossQ.ok, false);
  assert.equal(crossQ.reason, 'QUERY_MISMATCH');

  const crossOwn = extractRulesFromReceipt({ bundle: bundleAHost, packBytes: packA, expectedQuery: CROSS_QUESTION_QUERY });
  assert.equal(crossOwn.ok, false);
  assert.equal(crossOwn.reason, 'MISSING_REQUIRED_RULE');

  const swap = extractRulesFromReceipt({
    bundle: bundleA,
    packBytes: packA,
    expectedPin: { edition: 'edition-b', sha256: pins.editions['edition-b'].sha256, stateRoot: pins.editions['edition-b'].stateRoot },
  });
  assert.equal(swap.reason, 'PIN_EDITION_MISMATCH');

  const badMatch = structuredClone(bundleA);
  badMatch.receipt.match = 'any';
  assert.equal(extractRulesFromReceipt({ bundle: badMatch, packBytes: packA }).reason, 'MATCH_MODE_MISMATCH');

  const trunc = structuredClone(bundleA);
  trunc.receipt.returned[0].end -= 1;
  assert.equal(extractRulesFromReceipt({ bundle: trunc, packBytes: packA }).reason, 'TRUNCATED_OBJECT_SPAN');

  const dup = structuredClone(bundleA);
  dup.receipt.returned[1] = { ...dup.receipt.returned[0] };
  assert.equal(extractRulesFromReceipt({ bundle: dup, packBytes: packA }).reason, 'DUPLICATE_RETURNED_SPAN');

  const corrupt = Buffer.from(packA);
  corrupt[0] ^= 0xff;
  assert.equal(extractRulesFromReceipt({ bundle: bundleA, packBytes: corrupt }).reason, 'PACK_MOUNT_FAILED');
});
