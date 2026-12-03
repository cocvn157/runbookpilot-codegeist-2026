import Resolver from '@forge/resolver';
import { findIncidentByKeyOrId } from '../data/fixtures';
import {
  exportIncidentBriefAdf,
  exportIncidentBriefMarkdown
} from '../engine/attestationLedger';
import { analyzeDependencyTopology } from '../engine/dependencyTopology';
import { dispatchMcpTool } from '../engine/mcpWorkbench';
import { simulateRemediationPlaybook } from '../engine/playbookSimulator';
import { evaluateIncidentReadiness } from '../engine/runbookEngine';
import {
  buildForgeWorkspaceState,
  loadIncidentsAndLedgers,
  persistCommanderAttestation
} from '../services/forgeDataService';
import type { McpToolName, ReadinessVerdict, WhatIfPlaybookInput } from '../types';

const resolver = new Resolver();

resolver.define('getWorkspaceState', async (req) => {
  const payload = (req.payload ?? {}) as { incidentOrIssueKey?: string };
  const ctx = (req.context ?? {}) as {
    extension?: {
      issue?: { key?: string };
      project?: { key?: string };
    };
  };
  const issueKey = ctx.extension?.issue?.key ?? null;
  const projectKey = ctx.extension?.project?.key ?? null;

  return buildForgeWorkspaceState({
    incidentOrIssueKey: payload.incidentOrIssueKey,
    issueKey,
    projectKey
  });
});

resolver.define('simulatePlaybook', async (req) => {
  const payload = (req.payload ?? {}) as {
    incidentOrIssueKey?: string;
    simulation?: WhatIfPlaybookInput;
  };
  const { incidents, ledgers } = await loadIncidentsAndLedgers();
  const incident = findIncidentByKeyOrId(incidents, payload.incidentOrIssueKey);
  const ledger = ledgers[incident.incidentId] ?? [];
  return simulateRemediationPlaybook(incident, payload.simulation ?? {}, ledger);
});

resolver.define('runMcpTool', async (req) => {
  const payload = (req.payload ?? {}) as {
    tool?: McpToolName;
    args?: Record<string, unknown>;
  };
  const { incidents, ledgers } = await loadIncidentsAndLedgers();
  const tool = payload.tool ?? 'audit-runbook-drift';
  if (tool === 'record-commander-attestation') {
    const args = payload.args ?? {};
    const persisted = await persistCommanderAttestation({
      incidentOrIssueKey: String(args.incidentOrIssueKey ?? 'INC-401'),
      verdict: String(args.verdict ?? 'REVIEW_REQUIRED').toUpperCase() as ReadinessVerdict,
      attesterId: String(args.attesterId ?? ''),
      attesterName: String(args.attesterName ?? ''),
      attesterRole: typeof args.attesterRole === 'string' ? args.attesterRole : undefined,
      rationale: String(args.rationale ?? ''),
      postJiraComment: Boolean(args.postJiraComment)
    });
    if (!persisted.ok) {
      return dispatchMcpTool('record-commander-attestation', args, { incidents, ledgers });
    }
    ledgers[persisted.incident.incidentId] = persisted.ledger;
    return {
      ok: true,
      tool,
      summary: `Persisted SHA-256 attestation #${persisted.ledger[persisted.ledger.length - 1]?.seq ?? 1} on ${persisted.incident.jiraIssueKey}.`,
      reasoningTrace: [
        `1. Loaded incident ${persisted.incident.incidentId} (${persisted.incident.jiraIssueKey}).`,
        `2. Enforced non-commander guard against ${persisted.incident.onCallResponder.graphNodeId}.`,
        `3. Recorded attestation into @forge/kvs ledger (${persisted.verification.entryCount} entries).`,
        `4. Verified FIPS 180-4 SHA-256 chain integrity: ${persisted.verification.latestHash.slice(0, 16)}….`,
        '5. Returned persisted Incident Commander audit status.'
      ],
      citations: {
        jiraKeys: [persisted.incident.jiraIssueKey],
        confluenceIds: [persisted.incident.runbook.pageId, persisted.incident.postmortem.pageId],
        teamworkGraphNodes: [
          persisted.incident.serviceGraphNodeId,
          persisted.incident.incidentCommander.graphNodeId
        ]
      },
      data: {
        verification: persisted.verification,
        ledger: persisted.ledger
      }
    };
  }
  return dispatchMcpTool(tool, payload.args ?? {}, { incidents, ledgers });
});

resolver.define('recordAttestation', async (req) => {
  const payload = (req.payload ?? {}) as {
    incidentOrIssueKey: string;
    verdict: ReadinessVerdict;
    attesterId: string;
    attesterName: string;
    attesterRole?: string;
    rationale: string;
    postJiraComment?: boolean;
  };
  const persisted = await persistCommanderAttestation(payload);
  return {
    ok: persisted.ok,
    error: persisted.error,
    ledger: persisted.ledger,
    verification: persisted.verification
  };
});

resolver.define('exportIncidentBrief', async (req) => {
  const payload = (req.payload ?? {}) as { incidentOrIssueKey?: string };
  const { incidents, ledgers } = await loadIncidentsAndLedgers();
  const incident = findIncidentByKeyOrId(incidents, payload.incidentOrIssueKey);
  const ledger = ledgers[incident.incidentId] ?? [];
  const evaluation = evaluateIncidentReadiness(incident, ledger);
  const topology = analyzeDependencyTopology(incident, evaluation);

  return {
    incidentId: incident.incidentId,
    markdown: exportIncidentBriefMarkdown(incident, evaluation, topology, ledger),
    adf: exportIncidentBriefAdf(incident, evaluation, topology, ledger)
  };
});

export const handler = resolver.getDefinitions();
