import type {
  AttestationLedgerEntry,
  DependencyTopologyAnalysis,
  IncidentEvaluation,
  IncidentRecord,
  LedgerVerificationResult,
  ReadinessVerdict
} from '../types';

export const GENESIS_HASH = '0'.repeat(64);

const SHA256_K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
]);

function rotr(value: number, bits: number): number {
  return (value >>> bits) | (value << (32 - bits));
}

/**
 * Pure-TypeScript FIPS 180-4 SHA-256 implementation for deterministic hashing
 * across Node.js Forge runtime and browser Custom UI without external deps.
 */
export function sha256Hex(message: string): string {
  const bytes = new TextEncoder().encode(message);
  const bitLen = bytes.length * 8;
  const paddedLen = Math.ceil((bytes.length + 9) / 64) * 64;
  const padded = new Uint8Array(paddedLen);
  padded.set(bytes);
  padded[bytes.length] = 0x80;

  const view = new DataView(padded.buffer);
  const highBits = Math.floor(bitLen / 0x100000000);
  const lowBits = bitLen >>> 0;
  view.setUint32(paddedLen - 8, highBits, false);
  view.setUint32(paddedLen - 4, lowBits, false);

  let h0 = 0x6a09e667;
  let h1 = 0xbb67ae85;
  let h2 = 0x3c6ef372;
  let h3 = 0xa54ff53a;
  let h4 = 0x510e527f;
  let h5 = 0x9b05688c;
  let h6 = 0x1f83d9ab;
  let h7 = 0x5be0cd19;

  const w = new Uint32Array(64);

  for (let offset = 0; offset < paddedLen; offset += 64) {
    for (let i = 0; i < 16; i++) {
      w[i] = view.getUint32(offset + i * 4, false);
    }
    for (let i = 16; i < 64; i++) {
      const s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >>> 3);
      const s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
    }

    let a = h0;
    let b = h1;
    let c = h2;
    let d = h3;
    let e = h4;
    let f = h5;
    let g = h6;
    let h = h7;

    for (let i = 0; i < 64; i++) {
      const S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
      const ch = (e & f) ^ (~e & g);
      const temp1 = (h + S1 + ch + SHA256_K[i] + w[i]) >>> 0;
      const S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const temp2 = (S0 + maj) >>> 0;

      h = g;
      g = f;
      f = e;
      e = (d + temp1) >>> 0;
      d = c;
      c = b;
      b = a;
      a = (temp1 + temp2) >>> 0;
    }

    h0 = (h0 + a) >>> 0;
    h1 = (h1 + b) >>> 0;
    h2 = (h2 + c) >>> 0;
    h3 = (h3 + d) >>> 0;
    h4 = (h4 + e) >>> 0;
    h5 = (h5 + f) >>> 0;
    h6 = (h6 + g) >>> 0;
    h7 = (h7 + h) >>> 0;
  }

  return [h0, h1, h2, h3, h4, h5, h6, h7]
    .map((word) => word.toString(16).padStart(8, '0'))
    .join('');
}

export function computeLedgerEntryHash(entry: Omit<AttestationLedgerEntry, 'entryHash'>): string {
  const canonicalPayload = [
    entry.seq,
    entry.timestampIso,
    entry.incidentId,
    entry.jiraIssueKey,
    entry.verdict,
    entry.attesterId,
    entry.attesterName,
    entry.attesterRole,
    entry.rationale,
    entry.readinessScore,
    entry.prevHash
  ].join('|');
  return sha256Hex(canonicalPayload);
}

export function verifyLedgerChain(ledger: AttestationLedgerEntry[]): LedgerVerificationResult {
  if (ledger.length === 0) {
    return {
      valid: true,
      entryCount: 0,
      latestHash: GENESIS_HASH,
      brokenAtSeq: null,
      reason: 'Empty ledger (genesis state).'
    };
  }

  let expectedPrevHash = GENESIS_HASH;
  for (let idx = 0; idx < ledger.length; idx++) {
    const entry = ledger[idx];
    const expectedSeq = idx + 1;
    if (entry.seq !== expectedSeq) {
      return {
        valid: false,
        entryCount: ledger.length,
        latestHash: ledger[ledger.length - 1].entryHash,
        brokenAtSeq: entry.seq,
        reason: `Sequence mismatch at index ${idx}: expected ${expectedSeq}, got ${entry.seq}.`
      };
    }
    if (entry.prevHash !== expectedPrevHash) {
      return {
        valid: false,
        entryCount: ledger.length,
        latestHash: ledger[ledger.length - 1].entryHash,
        brokenAtSeq: entry.seq,
        reason: `Previous hash link broken at seq #${entry.seq}.`
      };
    }
    const recomputed = computeLedgerEntryHash({
      seq: entry.seq,
      timestampIso: entry.timestampIso,
      incidentId: entry.incidentId,
      jiraIssueKey: entry.jiraIssueKey,
      verdict: entry.verdict,
      attesterId: entry.attesterId,
      attesterName: entry.attesterName,
      attesterRole: entry.attesterRole,
      rationale: entry.rationale,
      readinessScore: entry.readinessScore,
      prevHash: entry.prevHash
    });
    if (recomputed !== entry.entryHash) {
      return {
        valid: false,
        entryCount: ledger.length,
        latestHash: ledger[ledger.length - 1].entryHash,
        brokenAtSeq: entry.seq,
        reason: `SHA-256 digest mismatch at seq #${entry.seq}.`
      };
    }
    expectedPrevHash = entry.entryHash;
  }

  return {
    valid: true,
    entryCount: ledger.length,
    latestHash: expectedPrevHash,
    brokenAtSeq: null,
    reason: `All ${ledger.length} FIPS 180-4 SHA-256 ledger entries verified.`
  };
}

export function appendAttestationEntry(
  incident: IncidentRecord,
  evaluation: IncidentEvaluation,
  existingLedger: AttestationLedgerEntry[],
  input: {
    verdict: ReadinessVerdict;
    attesterId: string;
    attesterName: string;
    attesterRole?: string;
    rationale: string;
  },
  timestampIso = new Date().toISOString()
): {
  ok: boolean;
  error?: string;
  ledger: AttestationLedgerEntry[];
  verification: LedgerVerificationResult;
} {
  const existingCheck = verifyLedgerChain(existingLedger);
  if (!existingCheck.valid) {
    return {
      ok: false,
      error: `Cannot append to tampered ledger: ${existingCheck.reason}`,
      ledger: existingLedger,
      verification: existingCheck
    };
  }

  const trimmedId = input.attesterId.trim();
  const trimmedName = input.attesterName.trim();
  const trimmedRationale = input.rationale.trim();

  if (!trimmedId || !trimmedName || !trimmedRationale) {
    return {
      ok: false,
      error: 'Attester accountId, displayName, and rationale are required.',
      ledger: existingLedger,
      verification: existingCheck
    };
  }

  // Strict non-commander guard: on-call responder cannot solo-close critical SEV-1 or unverified runbook
  if (
    trimmedId === incident.onCallResponder.accountId &&
    input.verdict === 'RUNBOOK_VERIFIED'
  ) {
    return {
      ok: false,
      error: `Non-commander guard blocked attestation: On-call responder ${incident.onCallResponder.displayName} (${trimmedId}) cannot solo-attest RUNBOOK_VERIFIED on ${incident.jiraIssueKey}. Require independent Incident Commander (${incident.incidentCommander.displayName}).`,
      ledger: existingLedger,
      verification: existingCheck
    };
  }

  if (
    incident.severity === 'SEV-1' &&
    input.verdict === 'RUNBOOK_VERIFIED' &&
    trimmedId !== incident.incidentCommander.accountId &&
    trimmedId !== incident.serviceOwner.accountId
  ) {
    return {
      ok: false,
      error: `SEV-1 closure requires designated Incident Commander (${incident.incidentCommander.displayName}) or Service Owner (${incident.serviceOwner.displayName}).`,
      ledger: existingLedger,
      verification: existingCheck
    };
  }

  const seq = existingLedger.length + 1;
  const prevHash = existingLedger.length > 0 ? existingLedger[existingLedger.length - 1].entryHash : GENESIS_HASH;
  const baseEntry: Omit<AttestationLedgerEntry, 'entryHash'> = {
    seq,
    timestampIso,
    incidentId: incident.incidentId,
    jiraIssueKey: incident.jiraIssueKey,
    verdict: input.verdict,
    attesterId: trimmedId,
    attesterName: trimmedName,
    attesterRole: input.attesterRole?.trim() || 'Incident Commander',
    rationale: trimmedRationale,
    readinessScore: evaluation.readinessScore,
    prevHash
  };

  const entry: AttestationLedgerEntry = {
    ...baseEntry,
    entryHash: computeLedgerEntryHash(baseEntry)
  };
  const nextLedger = [...existingLedger, entry];
  return {
    ok: true,
    ledger: nextLedger,
    verification: verifyLedgerChain(nextLedger)
  };
}

export function tamperLedgerForDrill(ledger: AttestationLedgerEntry[]): AttestationLedgerEntry[] {
  if (ledger.length === 0) return [];
  const copy = JSON.parse(JSON.stringify(ledger)) as AttestationLedgerEntry[];
  const last = copy[copy.length - 1];
  last.rationale = `${last.rationale} [TAMPERED_IN_DRILL]`;
  return copy;
}

export function exportIncidentBriefMarkdown(
  incident: IncidentRecord,
  evaluation: IncidentEvaluation,
  topology: DependencyTopologyAnalysis,
  ledger: AttestationLedgerEntry[]
): string {
  const verify = verifyLedgerChain(ledger);
  const gateLines = evaluation.gates
    .map((g) => `- **${g.label}** (${g.status}, ${g.score}/${g.maxScore}): ${g.summary}`)
    .join('\n');
  const ledgerLines = ledger
    .map(
      (e) =>
        `- #${e.seq} | ${e.verdict} | ${e.attesterName} (${e.attesterRole}) | sha256:${e.entryHash.slice(0, 16)}`
    )
    .join('\n');

  return [
    `# RunbookPilot Incident Readiness Packet — ${incident.jiraIssueKey}`,
    `- **Title:** ${incident.title}`,
    `- **Severity / Service:** ${incident.severity} | ${incident.serviceName} (\`${incident.serviceGraphNodeId}\`)`,
    `- **Readiness Score / Verdict:** ${evaluation.readinessScore}/100 | **${evaluation.verdict}**`,
    `- **Runbook:** ${incident.runbook.pageId} (${incident.runbook.daysSinceVerified}d old, ${incident.runbook.staleStepCount} stale steps)`,
    `- **Postmortem SLA:** ${incident.postmortem.pageId} (${incident.postmortem.hoursElapsed}h / ${incident.postmortem.slaTargetHours}h)`,
    `- **Teamwork Graph Quorum Ready:** ${topology.quorumReady ? 'YES' : 'NO'} (Solo-close blocked: ${topology.responderSoloCloseBlocked ? 'YES' : 'NO'})`,
    '',
    '## 6-Gate Evaluation',
    gateLines,
    '',
    `## SHA-256 Attestation Ledger (${verify.valid ? 'VALID' : 'TAMPERED'})`,
    ledgerLines || '- No attestation entries recorded yet.'
  ].join('\n');
}

export function exportIncidentBriefAdf(
  incident: IncidentRecord,
  evaluation: IncidentEvaluation,
  topology: DependencyTopologyAnalysis,
  ledger: AttestationLedgerEntry[]
): {
  version: 1;
  type: 'doc';
  content: Array<Record<string, unknown>>;
} {
  const verify = verifyLedgerChain(ledger);
  const latest = ledger[ledger.length - 1];

  return {
    version: 1,
    type: 'doc',
    content: [
      {
        type: 'heading',
        attrs: { level: 3 },
        content: [
          {
            type: 'text',
            text: `RunbookPilot Readiness: ${incident.jiraIssueKey} — ${evaluation.verdict} (${evaluation.readinessScore}/100)`
          }
        ]
      },
      {
        type: 'paragraph',
        content: [
          {
            type: 'text',
            text: `Service: ${incident.serviceName} (${incident.serviceGraphNodeId}) | Runbook: ${incident.runbook.pageId} (${incident.runbook.daysSinceVerified}d drift) | Postmortem: ${incident.postmortem.pageId} (${incident.postmortem.hoursElapsed}h/${incident.postmortem.slaTargetHours}h).`
          }
        ]
      },
      {
        type: 'bulletList',
        content: evaluation.gates.map((g) => ({
          type: 'listItem',
          content: [
            {
              type: 'paragraph',
              content: [
                {
                  type: 'text',
                  text: `[${g.status}] ${g.label} (${g.score}/${g.maxScore}): ${g.summary}`
                }
              ]
            }
          ]
        }))
      },
      {
        type: 'paragraph',
        content: [
          {
            type: 'text',
            text: `Quorum Ready: ${topology.quorumReady ? 'YES' : 'NO'} | Ledger Integrity: ${verify.valid ? 'VERIFIED' : 'INVALID'}${
              latest ? ` | Latest SHA-256: ${latest.entryHash.slice(0, 16)}` : ''
            }`
          }
        ]
      }
    ]
  };
}
