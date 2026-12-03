import {
  buildInitialLedgers,
  cloneIncidents,
  findIncidentByKeyOrId
} from '../../src/data/fixtures';
import {
  exportIncidentBriefAdf,
  exportIncidentBriefMarkdown,
  verifyLedgerChain
} from '../../src/engine/attestationLedger';
import { analyzeDependencyTopology } from '../../src/engine/dependencyTopology';
import { dispatchMcpTool } from '../../src/engine/mcpWorkbench';
import { simulateRemediationPlaybook } from '../../src/engine/playbookSimulator';
import { evaluateIncidentReadiness } from '../../src/engine/runbookEngine';
import type {
  AttestationLedgerEntry,
  DependencyTopologyAnalysis,
  IncidentEvaluation,
  IncidentRecord,
  LedgerVerificationResult,
  McpToolExecutionResult,
  McpToolName,
  PlaybookSimulationResult,
  ReadinessVerdict,
  WhatIfPlaybookInput,
  WorkspaceState
} from '../../src/types';

class StandaloneIncidentStore {
  incidents: IncidentRecord[] = cloneIncidents();
  ledgers: Record<string, AttestationLedgerEntry[]> = buildInitialLedgers(this.incidents);

  getWorkspaceState(incidentOrIssueKey?: string): WorkspaceState {
    const active = findIncidentByKeyOrId(this.incidents, incidentOrIssueKey ?? 'INC-401');
    const evaluations: Record<string, IncidentEvaluation> = {};
    const topologies: Record<string, DependencyTopologyAnalysis> = {};
    const ledgerVerifications: Record<string, LedgerVerificationResult> = {};

    for (const incident of this.incidents) {
      const ledger = this.ledgers[incident.incidentId] ?? [];
      const ev = evaluateIncidentReadiness(incident, ledger);
      evaluations[incident.incidentId] = ev;
      topologies[incident.incidentId] = analyzeDependencyTopology(incident, ev);
      ledgerVerifications[incident.incidentId] = verifyLedgerChain(ledger);
    }

    return {
      mode: 'standalone-demo',
      activeIncidentId: active.incidentId,
      activeIssueKey: null,
      activeProjectKey: null,
      incidents: this.incidents,
      evaluations,
      topologies,
      ledgers: this.ledgers,
      ledgerVerifications
    };
  }
}

type BridgeModule = typeof import('@forge/bridge');
let bridgeModulePromise: Promise<BridgeModule> | null = null;

function hasForgeBridge(): boolean {
  const g = globalThis as { __bridge?: { callBridge?: unknown } };
  return Boolean(g.__bridge && g.__bridge.callBridge);
}

async function getBridge(): Promise<BridgeModule> {
  if (!bridgeModulePromise) {
    bridgeModulePromise = import('@forge/bridge');
  }
  return bridgeModulePromise;
}

const standaloneStore = new StandaloneIncidentStore();
let isForgeHost: boolean | null = null;

async function detectForgeHost(): Promise<boolean> {
  if (isForgeHost !== null) return isForgeHost;
  try {
    if (!hasForgeBridge()) {
      isForgeHost = false;
      return false;
    }
    const bridge = await getBridge();
    const ctx = await Promise.race([
      bridge.view.getContext(),
      new Promise<null>((resolve) => setTimeout(() => resolve(null), 650))
    ]);
    isForgeHost = Boolean(ctx && typeof ctx === 'object');
  } catch {
    isForgeHost = false;
  }
  return isForgeHost;
}

async function invokeForge<T>(fnKey: string, payload?: Record<string, unknown>): Promise<T> {
  const bridge = await getBridge();
  const res = await bridge.invoke<T>(fnKey, payload);
  if (res && typeof res === 'object' && 'body' in res) {
    return (res as unknown as { body: T }).body;
  }
  return res as T;
}

export async function fetchWorkspaceState(incidentOrIssueKey?: string): Promise<WorkspaceState> {
  const forge = await detectForgeHost();
  if (forge) {
    try {
      return await invokeForge<WorkspaceState>('getWorkspaceState', { incidentOrIssueKey });
    } catch {
      // Fall back cleanly if Forge resolver is unavailable
    }
  }
  return standaloneStore.getWorkspaceState(incidentOrIssueKey);
}

export async function runPlaybookSimulation(
  incidentOrIssueKey: string,
  simulation: WhatIfPlaybookInput
): Promise<PlaybookSimulationResult> {
  const forge = await detectForgeHost();
  if (forge) {
    try {
      return await invokeForge<PlaybookSimulationResult>('simulatePlaybook', {
        incidentOrIssueKey,
        simulation
      });
    } catch {
      // Fall back locally
    }
  }
  const incident = findIncidentByKeyOrId(standaloneStore.incidents, incidentOrIssueKey);
  const ledger = standaloneStore.ledgers[incident.incidentId] ?? [];
  return simulateRemediationPlaybook(incident, simulation, ledger);
}

export async function executeMcpToolCall(
  tool: McpToolName,
  args: Record<string, unknown>
): Promise<McpToolExecutionResult> {
  const forge = await detectForgeHost();
  if (forge) {
    try {
      return await invokeForge<McpToolExecutionResult>('runMcpTool', { tool, args });
    } catch {
      // Fall back locally
    }
  }
  return dispatchMcpTool(tool, args, {
    incidents: standaloneStore.incidents,
    ledgers: standaloneStore.ledgers,
    nowIso: new Date().toISOString()
  });
}

export async function submitCommanderAttestation(payload: {
  incidentOrIssueKey: string;
  verdict: ReadinessVerdict;
  attesterId: string;
  attesterName: string;
  attesterRole?: string;
  rationale: string;
  postJiraComment: boolean;
}): Promise<{
  ok: boolean;
  error?: string;
  ledger: AttestationLedgerEntry[];
  verification: LedgerVerificationResult;
}> {
  const forge = await detectForgeHost();
  if (forge) {
    try {
      return await invokeForge<{
        ok: boolean;
        error?: string;
        ledger: AttestationLedgerEntry[];
        verification: LedgerVerificationResult;
      }>('recordAttestation', payload);
    } catch {
      // Fall back locally
    }
  }
  const incident = findIncidentByKeyOrId(standaloneStore.incidents, payload.incidentOrIssueKey);
  const res = dispatchMcpTool(
    'record-commander-attestation',
    {
      incidentOrIssueKey: incident.incidentId,
      verdict: payload.verdict,
      attesterId: payload.attesterId,
      attesterName: payload.attesterName,
      attesterRole: payload.attesterRole ?? 'Incident Commander',
      rationale: payload.rationale
    },
    {
      incidents: standaloneStore.incidents,
      ledgers: standaloneStore.ledgers,
      nowIso: new Date().toISOString()
    }
  );
  const ledger = standaloneStore.ledgers[incident.incidentId] ?? [];
  return {
    ok: res.ok,
    error: res.error,
    ledger,
    verification: verifyLedgerChain(ledger)
  };
}

export async function generateIncidentBrief(incidentOrIssueKey: string): Promise<{
  incidentId: string;
  markdown: string;
  adf: ReturnType<typeof exportIncidentBriefAdf>;
}> {
  const forge = await detectForgeHost();
  if (forge) {
    try {
      return await invokeForge<{
        incidentId: string;
        markdown: string;
        adf: ReturnType<typeof exportIncidentBriefAdf>;
      }>('exportIncidentBrief', { incidentOrIssueKey });
    } catch {
      // Fall back locally
    }
  }
  const incident = findIncidentByKeyOrId(standaloneStore.incidents, incidentOrIssueKey);
  const ledger = standaloneStore.ledgers[incident.incidentId] ?? [];
  const evaluation = evaluateIncidentReadiness(incident, ledger);
  const topology = analyzeDependencyTopology(incident, evaluation);
  return {
    incidentId: incident.incidentId,
    markdown: exportIncidentBriefMarkdown(incident, evaluation, topology, ledger),
    adf: exportIncidentBriefAdf(incident, evaluation, topology, ledger)
  };
}
