// Deterministic Kubernetes cluster admission & Pod Security Standards solver.
// Handles pod-to-container securityContext inheritance, init/app/ephemeral containers,
// Linux capability normalization & algebra, image digest/registry pinning, attestation
// freshness abstention, scoped PolicyExceptions, and strict 8-tier verdict precedence.
// Apache-2.0.

const SHA256_DIGEST_RE = /@sha256:[0-9a-f]{64}$/;
const VALID_CONTAINER_ROLES = new Set(['init', 'app', 'ephemeral']);

export function normalizeCapability(raw) {
  if (typeof raw !== 'string' || raw.trim().length === 0) {
    throw new Error(`Invalid capability token "${String(raw)}"`);
  }
  const up = raw.trim().toUpperCase();
  return up.startsWith('CAP_') ? up.slice(4) : up;
}

function assertBool(v, name) {
  if (typeof v !== 'boolean') throw new Error(`${name} must be boolean`);
}

function assertNonEmptyStr(v, name) {
  if (typeof v !== 'string' || v.trim().length === 0) throw new Error(`${name} must be non-empty string`);
}

function assertSafeNonNegInt(v, name) {
  if (typeof v !== 'number' || !Number.isSafeInteger(v) || v < 0) {
    throw new Error(`${name} must be non-negative safe integer, got ${String(v)}`);
  }
}

export function validateRules(rules) {
  if (!rules || typeof rules !== 'object' || Array.isArray(rules)) throw new Error('Policy rules object required');
  for (const k of [
    'forbidHostNetwork', 'forbidHostPID', 'forbidHostIPC', 'forbidHostPath',
    'evaluateInitContainers', 'evaluateEphemeralContainers', 'forbidPrivileged',
    'requireAllowPrivEscalationFalse', 'requireRunAsNonRoot', 'forbidUidZero',
    'requireReadOnlyRootFs', 'requireDropAll', 'requireImageDigest',
    'allowAdmissionExceptions', 'requireUnexpiredException',
  ]) {
    assertBool(rules[k], `rules.${k}`);
  }
  for (const k of ['allowedVolumeTypes', 'allowedSeccompTypes', 'allowedAddCaps', 'forbiddenCaps', 'allowedRegistries', 'exemptableControls']) {
    if (!Array.isArray(rules[k])) throw new Error(`rules.${k} must be array`);
  }
  assertSafeNonNegInt(rules.maxAttestationAgeSec, 'rules.maxAttestationAgeSec');
}

export function validateManifest(manifest) {
  if (!manifest || typeof manifest !== 'object' || Array.isArray(manifest)) {
    throw new Error('Workload manifest object required');
  }
  assertNonEmptyStr(manifest.workloadId, 'manifest.workloadId');
  assertNonEmptyStr(manifest.namespace, 'manifest.namespace');
  assertNonEmptyStr(manifest.workloadName, 'manifest.workloadName');
  assertSafeNonNegInt(manifest.admissionEpoch, 'manifest.admissionEpoch');
  assertBool(manifest.hostNetwork, 'manifest.hostNetwork');
  assertBool(manifest.hostPID, 'manifest.hostPID');
  assertBool(manifest.hostIPC, 'manifest.hostIPC');
  if (!Array.isArray(manifest.volumes)) throw new Error('manifest.volumes must be array');
  if (!Array.isArray(manifest.initContainers)) throw new Error('manifest.initContainers must be array');
  if (!Array.isArray(manifest.containers) || manifest.containers.length === 0) {
    throw new Error('manifest.containers must be non-empty array');
  }
  if (!Array.isArray(manifest.ephemeralContainers)) throw new Error('manifest.ephemeralContainers must be array');
  if (!Array.isArray(manifest.exceptions)) throw new Error('manifest.exceptions must be array');

  const seenNames = Object.create(null);
  const allGroups = [
    ['init', manifest.initContainers],
    ['app', manifest.containers],
    ['ephemeral', manifest.ephemeralContainers],
  ];
  for (const [role, list] of allGroups) {
    for (let i = 0; i < list.length; i++) {
      const c = list[i];
      if (!c || typeof c !== 'object' || Array.isArray(c)) throw new Error(`${role}[${i}] must be object`);
      assertNonEmptyStr(c.name, `${role}[${i}].name`);
      if (Object.prototype.hasOwnProperty.call(seenNames, c.name)) {
        throw new Error(`Duplicate container name "${c.name}"`);
      }
      seenNames[c.name] = true;
      assertNonEmptyStr(c.image, `${role}[${i}].image`);
      if (c.runAsUser !== undefined && c.runAsUser !== null) {
        assertSafeNonNegInt(c.runAsUser, `${role}[${i}].runAsUser`);
      }
    }
  }

  const seenExc = Object.create(null);
  for (let i = 0; i < manifest.exceptions.length; i++) {
    const ex = manifest.exceptions[i];
    if (!ex || typeof ex !== 'object' || Array.isArray(ex)) throw new Error(`exceptions[${i}] must be object`);
    assertNonEmptyStr(ex.id, `exceptions[${i}].id`);
    if (Object.prototype.hasOwnProperty.call(seenExc, ex.id)) throw new Error(`Duplicate exception id "${ex.id}"`);
    seenExc[ex.id] = true;
    assertNonEmptyStr(ex.namespace, `exceptions[${i}].namespace`);
    assertNonEmptyStr(ex.workloadName, `exceptions[${i}].workloadName`);
    assertNonEmptyStr(ex.containerName, `exceptions[${i}].containerName`);
    if (!VALID_CONTAINER_ROLES.has(ex.containerRole)) {
      throw new Error(`exceptions[${i}].containerRole invalid: "${String(ex.containerRole)}"`);
    }
    if (!Array.isArray(ex.controls)) throw new Error(`exceptions[${i}].controls must be array`);
    assertBool(ex.signed, `exceptions[${i}].signed`);
    assertSafeNonNegInt(ex.expiresAtEpoch, `exceptions[${i}].expiresAtEpoch`);
  }
}

function isApprovedRegistry(imageRef, allowedRegistries) {
  for (let i = 0; i < allowedRegistries.length; i++) {
    const prefix = allowedRegistries[i].endsWith('/') ? allowedRegistries[i] : `${allowedRegistries[i]}/`;
    if (imageRef.startsWith(prefix)) return true;
  }
  return false;
}

export function evaluateWorkloadManifest(manifest, rules) {
  validateRules(rules);
  validateManifest(manifest);

  // 1. Fail-closed runtime attestation freshness / verification predicate check
  const att = manifest.attestation;
  if (
    !att ||
    typeof att !== 'object' ||
    att.verified !== true ||
    typeof att.issuedAtEpoch !== 'number' ||
    !Number.isSafeInteger(att.issuedAtEpoch) ||
    att.issuedAtEpoch < 0 ||
    att.issuedAtEpoch > manifest.admissionEpoch ||
    (manifest.admissionEpoch - att.issuedAtEpoch) > rules.maxAttestationAgeSec
  ) {
    const ageSec = att && typeof att.issuedAtEpoch === 'number' ? manifest.admissionEpoch - att.issuedAtEpoch : null;
    return {
      workloadId: manifest.workloadId,
      editionId: rules.editionId ?? 'custom',
      verdict: 'ABSTAIN',
      reason: 'STALE_OR_UNVERIFIED_PREDICATE',
      detail: !att || att.verified !== true
        ? 'Admission attestation predicate is unverified (attestation.verified !== true)'
        : ageSec < 0
          ? `Admission attestation issuedAtEpoch is in the future (${-ageSec}s ahead)`
          : `Admission attestation is stale (${ageSec}s > max ${rules.maxAttestationAgeSec}s)`,
      admitted: false,
      blockingCount: 0,
      appliedExceptionIds: [],
      counts: { hostEscape: 0, privEsc: 0, capability: 0, image: 0, hardening: 0, exempted: 0 },
      findings: { hostEscape: [], privEsc: [], capability: [], image: [], hardening: [], exempted: [] },
      evaluatedContainers: [],
    };
  }

  const hostEscape = [];
  const privEsc = [];
  const capability = [];
  const image = [];
  const hardening = [];
  const exempted = [];
  const appliedExceptionSet = new Set();

  // 2. Host namespace & volume isolation checks (never exemptable)
  if (rules.forbidHostNetwork && manifest.hostNetwork) {
    hostEscape.push({ code: 'HOST_NETWORK', detail: 'Pod sets hostNetwork=true' });
  }
  if (rules.forbidHostPID && manifest.hostPID) {
    hostEscape.push({ code: 'HOST_PID', detail: 'Pod sets hostPID=true' });
  }
  if (rules.forbidHostIPC && manifest.hostIPC) {
    hostEscape.push({ code: 'HOST_IPC', detail: 'Pod sets hostIPC=true' });
  }

  const allowedVolSet = new Set(rules.allowedVolumeTypes);
  for (const vol of manifest.volumes) {
    if (!vol || typeof vol !== 'object' || typeof vol.type !== 'string') {
      throw new Error('Invalid volume definition');
    }
    if (rules.forbidHostPath && vol.type === 'hostPath') {
      hostEscape.push({ code: 'HOST_PATH_VOLUME', volume: vol.name, detail: `Volume "${vol.name}" mounts forbidden hostPath` });
    } else if (!allowedVolSet.has(vol.type)) {
      hostEscape.push({ code: 'DISALLOWED_VOLUME_TYPE', volume: vol.name, detail: `Volume "${vol.name}" uses disallowed type "${vol.type}"` });
    }
  }

  // 3. Index sorted valid PolicyExceptions for deterministic lookup
  const sortedExceptions = [...manifest.exceptions].sort((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0));
  const exemptableSet = new Set(rules.exemptableControls);

  function findException(containerName, containerRole, controlId) {
    if (!rules.allowAdmissionExceptions || !exemptableSet.has(controlId)) return null;
    for (let i = 0; i < sortedExceptions.length; i++) {
      const ex = sortedExceptions[i];
      const timeOk = !rules.requireUnexpiredException || ex.expiresAtEpoch >= manifest.admissionEpoch;
      if (
        ex.signed &&
        timeOk &&
        ex.namespace === manifest.namespace &&
        ex.workloadName === manifest.workloadName &&
        ex.containerName === containerName &&
        ex.containerRole === containerRole &&
        ex.controls.includes(controlId)
      ) {
        return ex;
      }
    }
    return null;
  }

  // 4. Evaluate all active container groups with Pod -> Container securityContext inheritance
  const podSc = manifest.podSecurityContext && typeof manifest.podSecurityContext === 'object' ? manifest.podSecurityContext : {};
  const allowedSeccompSet = new Set(rules.allowedSeccompTypes);
  const allowedAddCapSet = new Set(rules.allowedAddCaps.map(normalizeCapability));
  const forbiddenCapSet = new Set(rules.forbiddenCaps.map(normalizeCapability));

  const groups = [];
  if (rules.evaluateInitContainers) groups.push(['init', manifest.initContainers]);
  groups.push(['app', manifest.containers]);
  if (rules.evaluateEphemeralContainers) groups.push(['ephemeral', manifest.ephemeralContainers]);

  const evaluatedContainers = [];

  for (const [role, list] of groups) {
    const sortedList = [...list].sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
    for (const c of sortedList) {
      const effRunAsNonRoot = c.runAsNonRoot !== undefined ? c.runAsNonRoot === true : podSc.runAsNonRoot === true;
      const effRunAsUser = c.runAsUser !== undefined ? c.runAsUser : (podSc.runAsUser ?? null);
      const effSeccomp = c.seccompProfile !== undefined ? c.seccompProfile : (podSc.seccompProfile ?? 'Unconfined');
      const effPrivileged = c.privileged === true;
      const effAllowPrivEsc = c.allowPrivilegeEscalation !== undefined ? c.allowPrivilegeEscalation === true : true;
      const effReadOnlyRootFs = c.readOnlyRootFilesystem === true;

      const dropList = Array.isArray(c.capabilities?.drop) ? c.capabilities.drop.map(normalizeCapability) : [];
      const addList = Array.isArray(c.capabilities?.add) ? c.capabilities.add.map(normalizeCapability) : [];
      const dropSet = new Set(dropList);
      const addUnique = Array.from(new Set(addList)).sort();

      evaluatedContainers.push({
        name: c.name,
        role,
        image: c.image,
        effective: {
          privileged: effPrivileged,
          allowPrivilegeEscalation: effAllowPrivEsc,
          runAsNonRoot: effRunAsNonRoot,
          runAsUser: effRunAsUser,
          readOnlyRootFilesystem: effReadOnlyRootFs,
          seccompProfile: effSeccomp,
          droppedAll: dropSet.has('ALL'),
          addedCaps: addUnique,
        },
      });

      // 4a. Privilege escalation (never exemptable)
      if (rules.forbidPrivileged && effPrivileged) {
        privEsc.push({ container: c.name, role, code: 'PRIVILEGED_CONTAINER', detail: `${role}:${c.name} sets privileged=true` });
      }
      if (rules.requireAllowPrivEscalationFalse && effAllowPrivEsc) {
        privEsc.push({ container: c.name, role, code: 'ALLOW_PRIVILEGE_ESCALATION', detail: `${role}:${c.name} allows privilege escalation (explicit true or omitted default)` });
      }

      // 4b. Capabilities
      if (rules.requireDropAll && !dropSet.has('ALL')) {
        capability.push({ container: c.name, role, code: 'MISSING_DROP_ALL', detail: `${role}:${c.name} does not drop ALL Linux capabilities` });
      }
      for (const cap of addUnique) {
        if (cap === 'NET_ADMIN' && role === 'init') {
          const ex = findException(c.name, 'init', 'INIT_NET_ADMIN_MESH');
          if (ex) {
            appliedExceptionSet.add(ex.id);
            exempted.push({ container: c.name, role, control: 'INIT_NET_ADMIN_MESH', exceptionId: ex.id, detail: `init:${c.name} NET_ADMIN exempted by ${ex.id}` });
          } else {
            capability.push({ container: c.name, role, code: 'DISALLOWED_CAPABILITY', capability: cap, detail: `init:${c.name} adds forbidden capability NET_ADMIN without valid exception` });
          }
        } else if (forbiddenCapSet.has(cap) || !allowedAddCapSet.has(cap)) {
          capability.push({ container: c.name, role, code: 'DISALLOWED_CAPABILITY', capability: cap, detail: `${role}:${c.name} adds disallowed capability ${cap}` });
        }
      }

      // 4c. Image digest & registry policy (never exemptable)
      if (rules.requireImageDigest && !SHA256_DIGEST_RE.test(c.image)) {
        image.push({ container: c.name, role, code: 'UNPINNED_IMAGE_DIGEST', image: c.image, detail: `${role}:${c.name} image lacks immutable @sha256 digest` });
      }
      if (!isApprovedRegistry(c.image, rules.allowedRegistries)) {
        image.push({ container: c.name, role, code: 'UNTRUSTED_REGISTRY', image: c.image, detail: `${role}:${c.name} image registry outside allowlist` });
      }

      // 4d. Hardening controls
      if (rules.requireRunAsNonRoot && !effRunAsNonRoot) {
        hardening.push({ container: c.name, role, code: 'RUN_AS_NON_ROOT_MISSING', detail: `${role}:${c.name} does not enforce runAsNonRoot=true` });
      }
      if (rules.forbidUidZero && effRunAsUser === 0) {
        hardening.push({ container: c.name, role, code: 'UID_ZERO_FORBIDDEN', detail: `${role}:${c.name} runs as UID 0` });
      }
      if (!allowedSeccompSet.has(effSeccomp)) {
        hardening.push({ container: c.name, role, code: 'DISALLOWED_SECCOMP', seccompProfile: effSeccomp, detail: `${role}:${c.name} seccompProfile "${effSeccomp}" not allowed` });
      }
      if (rules.requireReadOnlyRootFs && !effReadOnlyRootFs) {
        const ex = role === 'init' ? findException(c.name, 'init', 'INIT_READ_ONLY_ROOT_FS') : null;
        if (ex) {
          appliedExceptionSet.add(ex.id);
          exempted.push({ container: c.name, role, control: 'INIT_READ_ONLY_ROOT_FS', exceptionId: ex.id, detail: `init:${c.name} writable rootFS exempted by ${ex.id}` });
        } else {
          hardening.push({ container: c.name, role, code: 'WRITABLE_ROOT_FS', detail: `${role}:${c.name} does not set readOnlyRootFilesystem=true` });
        }
      }
    }
  }

  const appliedExceptionIds = Array.from(appliedExceptionSet).sort();
  let verdict;
  if (hostEscape.length > 0) verdict = 'DENY_HOST_ESCAPE';
  else if (privEsc.length > 0) verdict = 'DENY_PRIVILEGE_ESCALATION';
  else if (capability.length > 0) verdict = 'DENY_CAPABILITY';
  else if (image.length > 0) verdict = 'DENY_IMAGE_POLICY';
  else if (hardening.length > 0) verdict = 'DENY_HARDENING';
  else if (appliedExceptionIds.length > 0) verdict = 'ADMIT_WITH_EXCEPTION';
  else verdict = 'ADMIT';

  const blockingCount = hostEscape.length + privEsc.length + capability.length + image.length + hardening.length;

  return {
    workloadId: manifest.workloadId,
    editionId: rules.editionId ?? 'custom',
    verdict,
    reason: null,
    admitted: verdict === 'ADMIT' || verdict === 'ADMIT_WITH_EXCEPTION',
    blockingCount,
    appliedExceptionIds,
    counts: {
      hostEscape: hostEscape.length,
      privEsc: privEsc.length,
      capability: capability.length,
      image: image.length,
      hardening: hardening.length,
      exempted: exempted.length,
    },
    findings: { hostEscape, privEsc, capability, image, hardening, exempted },
    evaluatedContainers,
  };
}
