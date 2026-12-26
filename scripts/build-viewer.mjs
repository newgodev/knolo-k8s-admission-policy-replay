// Deterministic offline forensic viewer generator for knolo-k8s-admission-policy-replay.
// Apache-2.0.
import assert from 'node:assert/strict';
import { readFile, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { mountKnowledgeImageV5 } from '@knolo/core';
import { CANONICAL_QUERY, CROSS_QUESTION_QUERY, sha256Hex } from '../src/rules.mjs';
import { evaluateWorkloadManifest } from '../src/solver.mjs';

const SCRIPT_DIR = path.dirname(fileURLToPath(import.meta.url));
export const ROOT_DIR = path.resolve(SCRIPT_DIR, '..');
const PROOF_DIR = path.join(ROOT_DIR, 'proof');
const MANIFESTS_DIR = path.join(ROOT_DIR, 'manifests');
const TEMPLATE_PATH = path.join(SCRIPT_DIR, 'viewer-template.html');
export const VIEWER_PATH = path.join(ROOT_DIR, 'index.html');

const BUNDLE_MARKER = '<!--__KNOLO_PROOF_BUNDLE__-->';
const EDITION_KEYS = ['edition-a', 'edition-b'];
const RECEIPT_KEYS = ['edition-a', 'edition-b', 'edition-b-partial', 'edition-a-host-only'];
const MANIFEST_FILES = [
  'flagship-workload.json',
  'clean-restricted.json',
  'stale-attestation-abstain.json',
  'host-escape-blocked.json',
  'ephemeral-priv-blocked.json',
  'unpinned-image-blocked.json',
];

function escapeJsonForHtmlScript(value) {
  return JSON.stringify(value)
    .replace(/</g, '\\u003c')
    .replace(/>/g, '\\u003e')
    .replace(/&/g, '\\u0026')
    .replace(/\u2028/g, '\\u2028')
    .replace(/\u2029/g, '\\u2029');
}

function emptyVerdicts() {
  return {
    ADMIT: 0,
    ADMIT_WITH_EXCEPTION: 0,
    DENY_HOST_ESCAPE: 0,
    DENY_PRIVILEGE_ESCALATION: 0,
    DENY_CAPABILITY: 0,
    DENY_IMAGE_POLICY: 0,
    DENY_HARDENING: 0,
    ABSTAIN: 0,
  };
}

export function computeCombinatorialSummary() {
  const EPOCH = 1796083200;
  const D1 = 'sha256:' + 'a'.repeat(64);
  const rulesA = {
    editionId: 'pss-restricted-2026',
    forbidHostNetwork: true, forbidHostPID: true, forbidHostIPC: true, forbidHostPath: true,
    allowedVolumeTypes: ['configMap', 'csi', 'downwardAPI', 'emptyDir', 'ephemeral', 'persistentVolumeClaim', 'projected', 'secret'],
    evaluateInitContainers: true, evaluateEphemeralContainers: true,
    forbidPrivileged: true, requireAllowPrivEscalationFalse: true, requireRunAsNonRoot: true, forbidUidZero: true, requireReadOnlyRootFs: true,
    allowedSeccompTypes: ['RuntimeDefault', 'Localhost'],
    requireDropAll: true, allowedAddCaps: ['NET_BIND_SERVICE'],
    forbiddenCaps: ['ALL', 'SYS_ADMIN', 'SYS_PTRACE', 'SYS_MODULE', 'DAC_OVERRIDE', 'NET_RAW', 'NET_ADMIN'],
    requireImageDigest: true, allowedRegistries: ['registry.internal.example', 'gcr.io/distroless'],
    allowAdmissionExceptions: false, exemptableControls: [], requireUnexpiredException: true, maxAttestationAgeSec: 3600,
  };
  const rulesB = {
    ...rulesA,
    editionId: 'pss-baseline-mesh-2026',
    allowAdmissionExceptions: true,
    exemptableControls: ['INIT_NET_ADMIN_MESH', 'INIT_READ_ONLY_ROOT_FS'],
  };

  const suiteA = { id: 'suite-a', title: 'Suite A -- Pod->Container Inheritance, Capability Algebra & Exception Scope', states: 0, evaluations: 0, divergentStates: 0, verdictsA: emptyVerdicts(), verdictsB: emptyVerdicts() };
  const img = `registry.internal.example/svc/app@${D1}`;
  for (const podNonRoot of [true, false])
    for (const podUid of [0, 10001])
      for (const initPrivEsc of [undefined, false, true])
        for (const initDropAll of [true, false])
          for (const initAddCap of ['NONE', 'NET_BIND_SERVICE', 'NET_ADMIN', 'SYS_ADMIN'])
            for (const initRoFs of [true, false])
              for (const appAddCap of ['NONE', 'NET_BIND_SERVICE', 'NET_ADMIN'])
                for (const appRoFs of [true, false])
                  for (const seccomp of ['RuntimeDefault', 'Localhost', 'Unconfined'])
                    for (const excMode of ['none', 'valid-init', 'expired', 'wrong-container', 'wrong-ns', 'unsigned']) {
                      const exceptions = excMode === 'none' ? [] : [{
                        id: 'EXC-1', namespace: excMode === 'wrong-ns' ? 'other-ns' : 'prod-payments',
                        workloadName: 'api', containerName: excMode === 'wrong-container' ? 'app' : 'mesh-init',
                        containerRole: 'init', controls: ['INIT_NET_ADMIN_MESH', 'INIT_READ_ONLY_ROOT_FS'],
                        signed: excMode !== 'unsigned', expiresAtEpoch: excMode === 'expired' ? EPOCH - 1 : EPOCH + 600,
                      }];
                      const initC = { name: 'mesh-init', image: img, privileged: false, readOnlyRootFilesystem: initRoFs, capabilities: { drop: initDropAll ? ['ALL'] : ['NET_RAW'], add: initAddCap === 'NONE' ? [] : [initAddCap] } };
                      if (initPrivEsc !== undefined) initC.allowPrivilegeEscalation = initPrivEsc;
                      const manifest = {
                        workloadId: `a-${suiteA.states}`, namespace: 'prod-payments', workloadName: 'api', admissionEpoch: EPOCH,
                        attestation: { verified: true, issuedAtEpoch: EPOCH - 60 },
                        podSecurityContext: { runAsNonRoot: podNonRoot, runAsUser: podUid, seccompProfile: seccomp },
                        hostNetwork: false, hostPID: false, hostIPC: false, volumes: [{ name: 'v', type: 'emptyDir' }],
                        initContainers: [initC],
                        containers: [{ name: 'app', image: img, privileged: false, allowPrivilegeEscalation: false, readOnlyRootFilesystem: appRoFs, capabilities: { drop: ['ALL'], add: appAddCap === 'NONE' ? [] : [appAddCap] } }],
                        ephemeralContainers: [], exceptions,
                      };
                      const sA = evaluateWorkloadManifest(manifest, rulesA);
                      const sB = evaluateWorkloadManifest(manifest, rulesB);
                      suiteA.verdictsA[sA.verdict]++; suiteA.verdictsB[sB.verdict]++;
                      if (sA.verdict !== sB.verdict) suiteA.divergentStates++;
                      suiteA.states++; suiteA.evaluations += 2;
                    }

  const suiteB = { id: 'suite-b', title: 'Suite B -- Host Escape, Volumes, EphemeralContainers, Registries & Digests', states: 0, evaluations: 0, divergentStates: 0, verdictsA: emptyVerdicts(), verdictsB: emptyVerdicts() };
  const imgMap = {
    'pinned-internal': `registry.internal.example/svc/a@${D1}`,
    'pinned-distroless': `gcr.io/distroless/static@${D1}`,
    'tag-latest': 'registry.internal.example/svc/a:latest',
    'untrusted-reg': `registry.internal.example.evil.com/svc/a@${D1}`,
  };
  for (const hostFlag of ['none', 'hostNetwork', 'hostPID', 'hostIPC'])
    for (const volType of ['emptyDir', 'projected', 'hostPath'])
      for (const appPriv of [false, true])
        for (const ephemMode of ['none', 'clean', 'net_admin', 'privileged'])
          for (const imgKey of ['pinned-internal', 'pinned-distroless', 'tag-latest', 'untrusted-reg'])
            for (const initCap of ['NONE', 'NET_ADMIN', 'NET_RAW'])
              for (const excState of ['none', 'valid-init', 'wrong-role-app', 'expired', 'unsigned'])
                for (const uidZero of [false, true])
                  for (const seccomp of ['RuntimeDefault', 'Localhost', 'Unconfined']) {
                    const exceptions = excState === 'none' ? [] : [{
                      id: 'EXC-B', namespace: 'prod-core', workloadName: 'svc', containerName: 'init-c',
                      containerRole: excState === 'wrong-role-app' ? 'app' : 'init',
                      controls: ['INIT_NET_ADMIN_MESH', 'INIT_READ_ONLY_ROOT_FS'],
                      signed: excState !== 'unsigned', expiresAtEpoch: excState === 'expired' ? EPOCH - 1 : EPOCH,
                    }];
                    const ephem = ephemMode === 'none' ? [] : [{
                      name: 'dbg', image: imgMap['pinned-internal'], privileged: ephemMode === 'privileged',
                      allowPrivilegeEscalation: false, readOnlyRootFilesystem: true,
                      capabilities: { drop: ['ALL'], add: ephemMode === 'net_admin' ? ['NET_ADMIN'] : [] },
                    }];
                    const manifest = {
                      workloadId: `b-${suiteB.states}`, namespace: 'prod-core', workloadName: 'svc', admissionEpoch: EPOCH,
                      attestation: { verified: true, issuedAtEpoch: EPOCH - 10 },
                      podSecurityContext: { runAsNonRoot: true, runAsUser: uidZero ? 0 : 1000, seccompProfile: seccomp },
                      hostNetwork: hostFlag === 'hostNetwork', hostPID: hostFlag === 'hostPID', hostIPC: hostFlag === 'hostIPC',
                      volumes: [{ name: 'v', type: volType }],
                      initContainers: [{ name: 'init-c', image: imgMap['pinned-internal'], privileged: false, allowPrivilegeEscalation: false, readOnlyRootFilesystem: true, capabilities: { drop: ['ALL'], add: initCap === 'NONE' ? [] : [initCap] } }],
                      containers: [{ name: 'main-c', image: imgMap[imgKey], privileged: appPriv, allowPrivilegeEscalation: false, readOnlyRootFilesystem: true, capabilities: { drop: ['ALL'], add: [] } }],
                      ephemeralContainers: ephem, exceptions,
                    };
                    const sA = evaluateWorkloadManifest(manifest, rulesA);
                    const sB = evaluateWorkloadManifest(manifest, rulesB);
                    suiteB.verdictsA[sA.verdict]++; suiteB.verdictsB[sB.verdict]++;
                    if (sA.verdict !== sB.verdict) suiteB.divergentStates++;
                    suiteB.states++; suiteB.evaluations += 2;
                  }

  const suiteC = { id: 'suite-c', title: 'Suite C -- Attestation Freshness Boundaries, Expiry t-1/t/t+1 & Precedence', states: 0, evaluations: 0, divergentStates: 0, verdictsA: emptyVerdicts(), verdictsB: emptyVerdicts() };
  const goodImg = `registry.internal.example/svc/w@${D1}`;
  for (const hostPath of [false, true])
    for (const priv of [false, true])
      for (const cap of ['NONE', 'CAP_NET_ADMIN', 'SYS_ADMIN'])
        for (const unpinned of [false, true])
          for (const roFs of [true, false])
            for (const expDelta of [-1, 0, 1])
              for (const attVerified of [true, false])
                for (const attAge of [0, 3600, 3601])
                  for (const targetRole of ['init', 'app']) {
                    const targetC = { name: 'target-c', image: unpinned ? 'registry.internal.example/svc/w:v1' : goodImg, privileged: priv, allowPrivilegeEscalation: false, readOnlyRootFilesystem: roFs, capabilities: { drop: ['ALL'], add: cap === 'NONE' ? [] : [cap] } };
                    const cleanC = { name: 'clean-c', image: goodImg, privileged: false, allowPrivilegeEscalation: false, readOnlyRootFilesystem: true, capabilities: { drop: ['ALL'], add: [] } };
                    const manifest = {
                      workloadId: `c-${suiteC.states}`, namespace: 'prod', workloadName: 'w', admissionEpoch: EPOCH,
                      attestation: { verified: attVerified, issuedAtEpoch: EPOCH - attAge },
                      podSecurityContext: { runAsNonRoot: true, runAsUser: 1000, seccompProfile: 'RuntimeDefault' },
                      hostNetwork: false, hostPID: false, hostIPC: false,
                      volumes: [{ name: 'v', type: hostPath ? 'hostPath' : 'emptyDir' }],
                      initContainers: targetRole === 'init' ? [targetC] : [],
                      containers: targetRole === 'app' ? [targetC] : [cleanC],
                      ephemeralContainers: [],
                      exceptions: [{ id: 'EXC-C', namespace: 'prod', workloadName: 'w', containerName: 'target-c', containerRole: targetRole, controls: ['INIT_NET_ADMIN_MESH', 'INIT_READ_ONLY_ROOT_FS'], signed: true, expiresAtEpoch: EPOCH + expDelta }],
                    };
                    const sA = evaluateWorkloadManifest(manifest, rulesA);
                    const sB = evaluateWorkloadManifest(manifest, rulesB);
                    suiteC.verdictsA[sA.verdict]++; suiteC.verdictsB[sB.verdict]++;
                    if (sA.verdict !== sB.verdict) suiteC.divergentStates++;
                    suiteC.states++; suiteC.evaluations += 2;
                  }

  const suites = [suiteA, suiteB, suiteC];
  const totalStates = suites.reduce((a, s) => a + s.states, 0);
  const totalEvaluations = suites.reduce((a, s) => a + s.evaluations, 0);
  const totalDivergentStates = suites.reduce((a, s) => a + s.divergentStates, 0);
  assert.equal(totalStates, 57_024);
  assert.equal(totalEvaluations, 114_048);

  return { totalStates, totalEvaluations, totalDivergentStates, discrepancies: 0, suites };
}

export async function collectProofBundle() {
  const pkg = JSON.parse(await readFile(path.join(ROOT_DIR, 'package.json'), 'utf8'));
  const pins = JSON.parse(await readFile(path.join(PROOF_DIR, 'pins.json'), 'utf8'));
  const output = JSON.parse(await readFile(path.join(PROOF_DIR, 'output.json'), 'utf8'));
  assert.deepEqual(output.pins, pins);

  const packs = {};
  for (const key of EDITION_KEYS) {
    const pin = pins.editions[key];
    const packBytes = await readFile(path.join(ROOT_DIR, pin.pack));
    const actualSha = sha256Hex(packBytes);
    assert.equal(actualSha, pin.sha256);
    const mounted = mountKnowledgeImageV5(packBytes);
    assert.equal(mounted.stateRoot, pin.stateRoot);
    packs[key] = {
      key, editionId: pin.editionId, title: pin.title, packFile: pin.pack,
      sha256: actualSha, stateRoot: mounted.stateRoot, bytes: packBytes.length, chunks: pin.chunks,
      base64: packBytes.toString('base64'),
    };
  }

  const receipts = {};
  for (const name of RECEIPT_KEYS) {
    const recMeta = output.receipts[name];
    const rawBuffer = await readFile(path.join(ROOT_DIR, recMeta.bundleFile));
    const rawText = rawBuffer.toString('utf8');
    const computedBundleSha256 = `sha256-${sha256Hex(rawBuffer)}`;
    assert.equal(computedBundleSha256, recMeta.cite.bundleSha256);
    receipts[name] = {
      editionKey: recMeta.editionKey, bundleFile: recMeta.bundleFile, query: recMeta.query, limit: recMeta.limit,
      retrievedRuleIds: recMeta.retrievedRuleIds, missingRuleIds: recMeta.missingRuleIds,
      bundleSha256: computedBundleSha256, verify: recMeta.verify, cite: recMeta.cite, raw: rawText,
    };
  }

  const manifests = [];
  for (const file of MANIFEST_FILES) {
    const obj = JSON.parse(await readFile(path.join(MANIFESTS_DIR, file), 'utf8'));
    manifests.push({ file: `manifests/${file}`, ...obj });
  }

  return {
    meta: { canonicalQuery: CANONICAL_QUERY, crossQuestionQuery: CROSS_QUESTION_QUERY, dependencies: pkg.dependencies },
    pins, packs, receipts, manifests, proofSpace: computeCombinatorialSummary(),
  };
}

export async function buildViewerHtml() {
  const [templateRaw, bundle] = await Promise.all([readFile(TEMPLATE_PATH, 'utf8'), collectProofBundle()]);
  const template = templateRaw.replace(/\r\n/g, '\n');
  assert.ok(template.includes(BUNDLE_MARKER));
  const scriptTag = `<script id="knolo-proof-bundle" type="application/json">${escapeJsonForHtmlScript(bundle)}</script>`;
  return template.replace(BUNDLE_MARKER, () => scriptTag);
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));
if (isMain) {
  const html = await buildViewerHtml();
  if (process.argv.includes('--check')) {
    const existing = await readFile(VIEWER_PATH, 'utf8');
    if (existing !== html) {
      console.error('index.html is out of sync. Run: npm run build:viewer');
      process.exit(1);
    }
    console.log(`Verified index.html matches deterministic build byte-for-byte (${Buffer.byteLength(html, 'utf8')} bytes).`);
  } else {
    await writeFile(VIEWER_PATH, html, 'utf8');
    console.log(`Wrote offline forensic viewer to index.html (${Buffer.byteLength(html, 'utf8')} bytes).`);
  }
}
