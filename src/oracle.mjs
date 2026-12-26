// Completely independent brute-force formal oracle for Kubernetes admission
// policy verification. Shares ZERO helper code with src/solver.mjs.
// Evaluates raw manifest lists via explicit bitmask/truth-table predicates.
// Apache-2.0.

function normCap(s) {
  const u = String(s).trim().toUpperCase();
  return u.startsWith('CAP_') ? u.slice(4) : u;
}

export function oracleEvaluateWorkloadManifest(manifest, rules) {
  // 1. Independent attestation predicate check
  const att = manifest.attestation;
  if (
    !att ||
    att.verified !== true ||
    !Number.isSafeInteger(att.issuedAtEpoch) ||
    att.issuedAtEpoch < 0 ||
    att.issuedAtEpoch > manifest.admissionEpoch ||
    manifest.admissionEpoch - att.issuedAtEpoch > rules.maxAttestationAgeSec
  ) {
    return {
      verdict: 'ABSTAIN',
      reason: 'STALE_OR_UNVERIFIED_PREDICATE',
      admitted: false,
      blockingCount: 0,
      appliedExceptionIds: [],
      counts: { hostEscape: 0, privEsc: 0, capability: 0, image: 0, hardening: 0, exempted: 0 },
    };
  }

  let hostEscapeCount = 0;
  if (rules.forbidHostNetwork && manifest.hostNetwork) hostEscapeCount++;
  if (rules.forbidHostPID && manifest.hostPID) hostEscapeCount++;
  if (rules.forbidHostIPC && manifest.hostIPC) hostEscapeCount++;
  for (let i = 0; i < manifest.volumes.length; i++) {
    const t = manifest.volumes[i].type;
    if (rules.forbidHostPath && t === 'hostPath') hostEscapeCount++;
    else if (!rules.allowedVolumeTypes.includes(t)) hostEscapeCount++;
  }

  const flat = [];
  if (rules.evaluateInitContainers) {
    for (const c of manifest.initContainers) flat.push({ role: 'init', c });
  }
  for (const c of manifest.containers) flat.push({ role: 'app', c });
  if (rules.evaluateEphemeralContainers) {
    for (const c of manifest.ephemeralContainers) flat.push({ role: 'ephemeral', c });
  }

  const podSc = manifest.podSecurityContext || {};
  const allowedAdd = rules.allowedAddCaps.map(normCap);
  const forbidden = rules.forbiddenCaps.map(normCap);

  let privEscCount = 0;
  let capCount = 0;
  let imgCount = 0;
  let hardCount = 0;
  let exemptedCount = 0;
  const usedExc = new Set();

  function matchExc(name, role, ctrl) {
    if (!rules.allowAdmissionExceptions || !rules.exemptableControls.includes(ctrl)) return null;
    const candidates = [];
    for (const ex of manifest.exceptions) {
      const okTime = !rules.requireUnexpiredException || ex.expiresAtEpoch >= manifest.admissionEpoch;
      if (
        ex.signed === true &&
        okTime &&
        ex.namespace === manifest.namespace &&
        ex.workloadName === manifest.workloadName &&
        ex.containerName === name &&
        ex.containerRole === role &&
        ex.controls.includes(ctrl)
      ) {
        candidates.push(ex.id);
      }
    }
    candidates.sort();
    return candidates.length > 0 ? candidates[0] : null;
  }

  for (let i = 0; i < flat.length; i++) {
    const { role, c } = flat[i];

    // Privilege escalation
    if (rules.forbidPrivileged && c.privileged === true) privEscCount++;
    const allowPE = c.allowPrivilegeEscalation === undefined ? true : c.allowPrivilegeEscalation === true;
    if (rules.requireAllowPrivEscalationFalse && allowPE) privEscCount++;

    // Capabilities
    const drops = (c.capabilities && Array.isArray(c.capabilities.drop)) ? c.capabilities.drop.map(normCap) : [];
    const addsRaw = (c.capabilities && Array.isArray(c.capabilities.add)) ? c.capabilities.add.map(normCap) : [];
    const adds = Array.from(new Set(addsRaw));
    if (rules.requireDropAll && !drops.includes('ALL')) capCount++;
    for (const cap of adds) {
      if (cap === 'NET_ADMIN' && role === 'init') {
        const hit = matchExc(c.name, 'init', 'INIT_NET_ADMIN_MESH');
        if (hit) { exemptedCount++; usedExc.add(hit); }
        else capCount++;
      } else if (forbidden.includes(cap) || !allowedAdd.includes(cap)) {
        capCount++;
      }
    }

    // Image
    if (rules.requireImageDigest && !/@sha256:[0-9a-f]{64}$/.test(c.image)) imgCount++;
    let regOk = false;
    for (const r of rules.allowedRegistries) {
      const pfx = r.endsWith('/') ? r : `${r}/`;
      if (c.image.startsWith(pfx)) { regOk = true; break; }
    }
    if (!regOk) imgCount++;

    // Hardening
    const nonRoot = c.runAsNonRoot !== undefined ? c.runAsNonRoot === true : podSc.runAsNonRoot === true;
    const uid = c.runAsUser !== undefined ? c.runAsUser : (podSc.runAsUser !== undefined ? podSc.runAsUser : null);
    const seccomp = c.seccompProfile !== undefined ? c.seccompProfile : (podSc.seccompProfile || 'Unconfined');
    const roFs = c.readOnlyRootFilesystem === true;

    if (rules.requireRunAsNonRoot && !nonRoot) hardCount++;
    if (rules.forbidUidZero && uid === 0) hardCount++;
    if (!rules.allowedSeccompTypes.includes(seccomp)) hardCount++;
    if (rules.requireReadOnlyRootFs && !roFs) {
      const hit = role === 'init' ? matchExc(c.name, 'init', 'INIT_READ_ONLY_ROOT_FS') : null;
      if (hit) { exemptedCount++; usedExc.add(hit); }
      else hardCount++;
    }
  }

  const appliedExceptionIds = Array.from(usedExc).sort();
  let verdict;
  if (hostEscapeCount > 0) verdict = 'DENY_HOST_ESCAPE';
  else if (privEscCount > 0) verdict = 'DENY_PRIVILEGE_ESCALATION';
  else if (capCount > 0) verdict = 'DENY_CAPABILITY';
  else if (imgCount > 0) verdict = 'DENY_IMAGE_POLICY';
  else if (hardCount > 0) verdict = 'DENY_HARDENING';
  else if (appliedExceptionIds.length > 0) verdict = 'ADMIT_WITH_EXCEPTION';
  else verdict = 'ADMIT';

  return {
    verdict,
    reason: null,
    admitted: verdict === 'ADMIT' || verdict === 'ADMIT_WITH_EXCEPTION',
    blockingCount: hostEscapeCount + privEscCount + capCount + imgCount + hardCount,
    appliedExceptionIds,
    counts: {
      hostEscape: hostEscapeCount,
      privEsc: privEscCount,
      capability: capCount,
      image: imgCount,
      hardening: hardCount,
      exempted: exemptedCount,
    },
  };
}
