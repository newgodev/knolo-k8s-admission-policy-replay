// Offline dual-edition Kubernetes admission replay demonstration.
// Apache-2.0.
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { runHostGate } from './host.mjs';

const ROOT_DIR = path.dirname(fileURLToPath(import.meta.url));
const PROOF_DIR = path.join(ROOT_DIR, 'proof');
const FLAGSHIP = path.join(ROOT_DIR, 'manifests', 'flagship-workload.json');
const STALE = path.join(ROOT_DIR, 'manifests', 'stale-attestation-abstain.json');

const scenarios = [
  {
    label: '1. Edition A (PSS Restricted 2026) -- Full 4/4 Rules',
    packPath: path.join(PROOF_DIR, 'edition-a.v5'),
    receiptPath: path.join(PROOF_DIR, 'edition-a.receipt.json'),
    manifestPath: FLAGSHIP,
    expectEdition: 'edition-a',
  },
  {
    label: '2. Edition B (PSS Baseline + Mesh Exception 2026) -- Same Query, Full 4/4 Rules',
    packPath: path.join(PROOF_DIR, 'edition-b.v5'),
    receiptPath: path.join(PROOF_DIR, 'edition-b.receipt.json'),
    manifestPath: FLAGSHIP,
    expectEdition: 'edition-b',
  },
  {
    label: '3. Valid-Receipt Abstention (Edition B, limit: 2 Partial Retrieval)',
    packPath: path.join(PROOF_DIR, 'edition-b.v5'),
    receiptPath: path.join(PROOF_DIR, 'edition-b-partial.receipt.json'),
    manifestPath: FLAGSHIP,
    expectEdition: 'edition-b',
  },
  {
    label: '4. Valid-Receipt Abstention (Edition B, Full 4/4 Rules + Stale Attestation > 3600s)',
    packPath: path.join(PROOF_DIR, 'edition-b.v5'),
    receiptPath: path.join(PROOF_DIR, 'edition-b.receipt.json'),
    manifestPath: STALE,
    expectEdition: 'edition-b',
  },
  {
    label: '5. Cross-Edition Pin Swap Trap (Edition A Pair vs Edition B Pin)',
    packPath: path.join(PROOF_DIR, 'edition-a.v5'),
    receiptPath: path.join(PROOF_DIR, 'edition-a.receipt.json'),
    manifestPath: FLAGSHIP,
    expectEdition: 'edition-b',
  },
  {
    label: '6. Cross-Question Replay Trap (Valid Host-Only Receipt vs Canonical Gate)',
    packPath: path.join(PROOF_DIR, 'edition-a.v5'),
    receiptPath: path.join(PROOF_DIR, 'edition-a-host-only.receipt.json'),
    manifestPath: FLAGSHIP,
    expectEdition: 'edition-a',
  },
];

console.log('Knolo Kubernetes Admission & Pod Security Replay -- Flagship Workload: prod-payments/payments-api');
console.log('Note: A receipt is an integrity check; it does not mean a claim is proven.\n');

for (const sc of scenarios) {
  const res = await runHostGate(sc);
  const p = res.payload;
  const summary = p.verdict === 'ABSTAIN'
    ? `ABSTAIN (${p.reason}) [exit=${res.exitCode}, receiptVerified=${p.receiptVerified}] -- ${p.detail}`
    : `${p.verdict} [exit=${res.exitCode}, edition=${p.editionId}, blocking=${p.evaluation.blockingCount}, exceptions=${p.evaluation.appliedExceptionIds.join(',') || 'none'}]`;
  console.log(sc.label);
  console.log(`  -> ${summary}\n`);
}
