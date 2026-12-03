import api, { route } from '@forge/api';
import { kvs } from '@forge/kvs';
import { buildInitialLedgers, cloneIncidents, findIncidentByKeyOrId } from '../data/fixtures';
import {
  appendAttestationEntry,
  exportIncidentBriefAdf,
  verifyLedgerChain
} from '../engine/attestationLedger';
import { analyzeDependencyTopology } from '../engine/dependencyTopology';
import { evaluateIncidentReadiness } from '../engine/runbookEngine';
import type {
  AttestationLedgerEntry,
  DependencyTopologyAnalysis,
  IncidentEvaluation,
  IncidentRecord,
  LedgerVerificationResult,
  ReadinessVerdict,
  WorkspaceState
} from '../types';

const KVS_INCIDENTS_KEY = 'runbookpilot:incidents:v1';
const ledgerStorageKey = (incidentId: string): string => `runbookpilot:ledger:${incidentId}:v1`;

export async function loadIncidentsAndLedgers(): Promise<{
  incidents: IncidentRecord[];
  ledgers: Record<string, AttestationLedgerEntry[]>;
}> {
  let incidents: IncidentRecord[] = cloneIncidents();
  try {
    const stored = await kvs.get<IncidentRecord[]>(KVS_INCIDENTS_KEY);
    if (Array.isArray(stored) && stored.length > 0) {
      incidents = stored;
    } else {
      await kvs.set(KVS_INCIDENTS_KEY, incidents);
    }
  } catch {
    // Graceful fallback outside Forge KVS runtime
  }

  const defaults = buildInitialLedgers(incidents);
  const ledgers: Record<string, AttestationLedgerEntry[]> = {};

  for (const incident of incidents) {
    try {
      const storedLedger = await kvs.get<AttestationLedgerEntry[]>(
        ledgerStorageKey(incident.incidentId)
      );
      if (Array.isArray(storedLedger) && storedLedger.length > 0) {
        ledgers[incident.incidentId] = storedLedger;
      } else {
        ledgers[incident.incidentId] = defaults[incident.incidentId] ?? [];
        await kvs.set(ledgerStorageKey(incident.incidentId), ledgers[incident.incidentId]);
      }
    } catch {
      ledgers[incident.incidentId] = defaults[incident.incidentId] ?? [];
    }
  }

  return { incidents, ledgers };
}

export async function enrichIncidentFromJiraContext(
  incident: IncidentRecord,
  issueKey?: string | null
): Promise<IncidentRecord> {
  if (!issueKey) return incident;
  try {
    const response = await api.asApp().requestJira(route`/rest/api/3/issue/${issueKey}`, {
      headers: { Accept: 'application/json' }
    });
    if (!response.ok) {
      return incident;
    }
    const issueJson = (await response.json()) as {
      key?: string;
      fields?: { summary?: string; project?: { key?: string } };
    };
    const summary = issueJson.fields?.summary;
    const projectKey = issueJson.fields?.project?.key;
    return {
      ...incident,
      jiraIssueKey: issueJson.key ?? incident.jiraIssueKey,
      projectKey: projectKey ?? incident.projectKey,
      summary: summary ? `${summary} — ${incident.summary}` : incident.summary
    };
  } catch {
    return incident;
  }
}

export async function buildForgeWorkspaceState(options: {
  incidentOrIssueKey?: string;
  issueKey?: string | null;
  projectKey?: string | null;
}): Promise<WorkspaceState> {
  const { incidents, ledgers } = await loadIncidentsAndLedgers();
  const targetKey = options.incidentOrIssueKey ?? options.issueKey ?? 'INC-401';
  const baseActive = findIncidentByKeyOrId(incidents, targetKey);
  const enrichedActive = await enrichIncidentFromJiraContext(baseActive, options.issueKey);

  const resolvedIncidents = incidents.map((inc) =>
    inc.incidentId === enrichedActive.incidentId ? enrichedActive : inc
  );

  const evaluations: Record<string, IncidentEvaluation> = {};
  const topologies: Record<string, DependencyTopologyAnalysis> = {};
  const ledgerVerifications: Record<string, LedgerVerificationResult> = {};

  for (const incident of resolvedIncidents) {
    const ledger = ledgers[incident.incidentId] ?? [];
    const ev = evaluateIncidentReadiness(incident, ledger);
    evaluations[incident.incidentId] = ev;
    topologies[incident.incidentId] = analyzeDependencyTopology(incident, ev);
    ledgerVerifications[incident.incidentId] = verifyLedgerChain(ledger);
  }

  return {
    mode: 'forge-live',
    activeIncidentId: enrichedActive.incidentId,
    activeIssueKey: options.issueKey ?? null,
    activeProjectKey: options.projectKey ?? null,
    incidents: resolvedIncidents,
    evaluations,
    topologies,
    ledgers,
    ledgerVerifications
  };
}

export async function persistCommanderAttestation(params: {
  incidentOrIssueKey: string;
  verdict: ReadinessVerdict;
  attesterId: string;
  attesterName: string;
  attesterRole?: string;
  rationale: string;
  postJiraComment?: boolean;
}): Promise<{
  ok: boolean;
  error?: string;
  incident: IncidentRecord;
  ledger: AttestationLedgerEntry[];
  verification: LedgerVerificationResult;
}> {
  const { incidents, ledgers } = await loadIncidentsAndLedgers();
  const incident = findIncidentByKeyOrId(incidents, params.incidentOrIssueKey);
  const existingLedger = ledgers[incident.incidentId] ?? [];
  const evaluation = evaluateIncidentReadiness(incident, existingLedger);

  const result = appendAttestationEntry(incident, evaluation, existingLedger, {
    verdict: params.verdict,
    attesterId: params.attesterId,
    attesterName: params.attesterName,
    attesterRole: params.attesterRole,
    rationale: params.rationale
  });

  if (!result.ok) {
    return {
      ok: false,
      error: result.error,
      incident,
      ledger: existingLedger,
      verification: result.verification
    };
  }

  try {
    await kvs.set(ledgerStorageKey(incident.incidentId), result.ledger);
  } catch {
    // Non-fatal in standalone test contexts
  }

  if (params.postJiraComment) {
    try {
      const updatedEval = evaluateIncidentReadiness(incident, result.ledger);
      const updatedTopology = analyzeDependencyTopology(incident, updatedEval);
      const adfBody = exportIncidentBriefAdf(incident, updatedEval, updatedTopology, result.ledger);
      await api.asApp().requestJira(route`/rest/api/3/issue/${incident.jiraIssueKey}/comment`, {
        method: 'POST',
        headers: {
          Accept: 'application/json',
          'Content-Type': 'application/json'
        },
        body: JSON.stringify({ body: adfBody })
      });
    } catch {
      // Best-effort Jira comment posting when running without live Jira issue
    }
  }

  return {
    ok: true,
    incident,
    ledger: result.ledger,
    verification: result.verification
  };
}
