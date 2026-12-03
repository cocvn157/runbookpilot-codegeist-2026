import { dispatchMcpTool } from '../engine/mcpWorkbench';
import { loadIncidentsAndLedgers, persistCommanderAttestation } from '../services/forgeDataService';
import type { ReadinessVerdict } from '../types';

function extractPayload(event: unknown): Record<string, unknown> {
  if (!event || typeof event !== 'object') return {};
  const obj = event as Record<string, unknown>;
  if (obj.payload && typeof obj.payload === 'object') {
    return obj.payload as Record<string, unknown>;
  }
  return obj;
}

export async function auditRunbookDriftAction(event: unknown) {
  const args = extractPayload(event);
  const { incidents, ledgers } = await loadIncidentsAndLedgers();
  return dispatchMcpTool('audit-runbook-drift', args, { incidents, ledgers });
}

export async function simulateRemediationPlaybookAction(event: unknown) {
  const args = extractPayload(event);
  const { incidents, ledgers } = await loadIncidentsAndLedgers();
  return dispatchMcpTool('simulate-remediation-playbook', args, { incidents, ledgers });
}

export async function verifyPostmortemSlaAction(event: unknown) {
  const args = extractPayload(event);
  const { incidents, ledgers } = await loadIncidentsAndLedgers();
  return dispatchMcpTool('verify-postmortem-sla', args, { incidents, ledgers });
}

export async function recordCommanderAttestationAction(event: unknown) {
  const args = extractPayload(event);
  const { incidents, ledgers } = await loadIncidentsAndLedgers();
  const persisted = await persistCommanderAttestation({
    incidentOrIssueKey: String(args.incidentOrIssueKey ?? 'INC-401'),
    verdict: String(args.verdict ?? 'REVIEW_REQUIRED').toUpperCase() as ReadinessVerdict,
    attesterId: String(args.attesterId ?? ''),
    attesterName: String(args.attesterName ?? ''),
    attesterRole: typeof args.attesterRole === 'string' ? args.attesterRole : 'Incident Commander',
    rationale: String(args.rationale ?? ''),
    postJiraComment: Boolean(args.postJiraComment)
  });

  if (!persisted.ok) {
    return dispatchMcpTool('record-commander-attestation', args, { incidents, ledgers });
  }

  ledgers[persisted.incident.incidentId] = persisted.ledger;
  return dispatchMcpTool(
    'audit-runbook-drift',
    { incidentOrIssueKey: persisted.incident.incidentId },
    { incidents, ledgers }
  );
}
