import { findIncidentByKeyOrId } from '../data/fixtures';
import { appendAttestationEntry } from './attestationLedger';
import { analyzeDependencyTopology } from './dependencyTopology';
import { simulateRemediationPlaybook } from './playbookSimulator';
import { evaluateIncidentReadiness } from './runbookEngine';
import type {
  AttestationLedgerEntry,
  IncidentRecord,
  McpToolExecutionResult,
  McpToolName,
  ReadinessVerdict
} from '../types';

export function dispatchMcpTool(
  tool: McpToolName,
  args: Record<string, unknown>,
  context: {
    incidents: IncidentRecord[];
    ledgers: Record<string, AttestationLedgerEntry[]>;
    nowIso?: string;
  }
): McpToolExecutionResult {
  const { incidents, ledgers, nowIso } = context;

  if (tool === 'audit-runbook-drift') {
    const key = typeof args.incidentOrIssueKey === 'string' ? args.incidentOrIssueKey : 'INC-401';
    const incident = findIncidentByKeyOrId(incidents, key);
    const ledger = ledgers[incident.incidentId] ?? [];
    const evaluation = evaluateIncidentReadiness(incident, ledger);
    const topology = analyzeDependencyTopology(incident, evaluation);

    return {
      ok: true,
      tool,
      summary: `${incident.jiraIssueKey} (${incident.severity}) scored ${evaluation.readinessScore}/100 — Verdict: ${evaluation.verdict}. Drift age ${incident.runbook.daysSinceVerified}d, ${incident.runbook.staleStepCount} stale step(s).`,
      reasoningTrace: [
        `1. Resolved incident ${incident.incidentId} (${incident.jiraIssueKey}) on service ${incident.serviceGraphNodeId}.`,
        `2. Audited Confluence runbook ${incident.runbook.pageId} against commit ${incident.runbook.latestDeploymentSha} (${incident.runbook.commitsSinceRunbookUpdate} commits behind).`,
        `3. Checked postmortem ${incident.postmortem.pageId} 48h SLA (${incident.postmortem.hoursElapsed}h elapsed) and ${incident.actionItems.length} action items.`,
        `4. Executed static + dry-run rollback safety checks (${evaluation.rollbackDryRunPassed ? 'PASSED' : `BLOCKED: ${evaluation.unsafeRollbackFlags.join(', ') || 'exit != 0'}`}).`,
        `5. Verified Teamwork Graph non-commander quorum (solo-close blocked: ${evaluation.responderSoloCloseBlocked}).`
      ],
      citations: {
        jiraKeys: [incident.jiraIssueKey, ...incident.actionItems.map((a) => a.jiraKey)],
        confluenceIds: [incident.runbook.pageId, incident.postmortem.pageId],
        teamworkGraphNodes: [
          incident.serviceGraphNodeId,
          incident.teamGraphNodeId,
          incident.onCallResponder.graphNodeId,
          incident.incidentCommander.graphNodeId
        ]
      },
      data: {
        incident,
        evaluation,
        topology
      }
    };
  }

  if (tool === 'simulate-remediation-playbook') {
    const key = typeof args.incidentOrIssueKey === 'string' ? args.incidentOrIssueKey : 'INC-401';
    const incident = findIncidentByKeyOrId(incidents, key);
    const ledger = ledgers[incident.incidentId] ?? [];
    const sim = simulateRemediationPlaybook(
      incident,
      {
        patchStaleStepsCount:
          typeof args.patchStaleStepsCount === 'number' ? args.patchStaleStepsCount : undefined,
        markRunbookVerifiedToday: Boolean(args.markRunbookVerifiedToday),
        publishPostmortemNow: Boolean(args.publishPostmortemNow),
        slaClockDeltaHours:
          typeof args.slaClockDeltaHours === 'number' ? args.slaClockDeltaHours : undefined,
        assignMissingActionOwners: Boolean(args.assignMissingActionOwners),
        sanitizeRollbackCommands: Boolean(args.sanitizeRollbackCommands),
        assignIndependentCommander: Boolean(args.assignIndependentCommander)
      },
      ledger
    );

    return {
      ok: true,
      tool,
      summary: `Simulated remediation on ${incident.jiraIssueKey}: ${sim.before.readinessScore} -> ${sim.after.readinessScore}/100 (${sim.before.verdict} -> ${sim.after.verdict}).`,
      reasoningTrace: [
        `1. Snapshotted baseline evaluation for ${incident.jiraIssueKey} (${sim.before.readinessScore}/100, ${sim.before.verdict}).`,
        `2. Applied ${sim.appliedActions.length} non-destructive playbook override(s) in isolated simulation memory.`,
        `3. Re-evaluated all 6 SRE gates including rollback dry-run safety and postmortem 48h SLA.`,
        `4. Computed score delta (${sim.scoreDelta >= 0 ? `+${sim.scoreDelta}` : sim.scoreDelta}) without mutating Forge storage.`,
        `5. Generated ${sim.recommendations.length} next-step recommendation(s).`
      ],
      citations: {
        jiraKeys: [incident.jiraIssueKey],
        confluenceIds: [incident.runbook.pageId, incident.postmortem.pageId],
        teamworkGraphNodes: [incident.serviceGraphNodeId, incident.incidentCommander.graphNodeId]
      },
      data: {
        simulation: sim
      }
    };
  }

  if (tool === 'verify-postmortem-sla') {
    const filterKey = typeof args.projectOrServiceKey === 'string' ? args.projectOrServiceKey.trim().toUpperCase() : 'INC';
    const verdictFilter =
      typeof args.verdictFilter === 'string' && args.verdictFilter.trim().length > 0
        ? (args.verdictFilter.trim().toUpperCase() as ReadinessVerdict)
        : null;
    const maxRecords =
      typeof args.maxRecords === 'number' && args.maxRecords > 0
        ? Math.min(25, Math.floor(args.maxRecords))
        : 10;

    const matching = incidents.filter((inc) => {
      if (!filterKey || filterKey === 'INC' || filterKey === 'ALL') return true;
      return (
        inc.projectKey.toUpperCase() === filterKey ||
        inc.serviceId.toUpperCase() === filterKey ||
        inc.incidentId.toUpperCase() === filterKey
      );
    });

    const rows = matching
      .map((inc) => {
        const ev = evaluateIncidentReadiness(inc, ledgers[inc.incidentId] ?? []);
        return {
          incidentId: inc.incidentId,
          jiraIssueKey: inc.jiraIssueKey,
          severity: inc.severity,
          serviceId: inc.serviceId,
          readinessScore: ev.readinessScore,
          verdict: ev.verdict,
          daysSinceVerified: inc.runbook.daysSinceVerified,
          postmortemPageId: inc.postmortem.pageId,
          hoursElapsed: inc.postmortem.hoursElapsed,
          slaTargetHours: inc.postmortem.slaTargetHours,
          postmortemSlaBreached: ev.postmortemSlaBreached,
          orphanedActionCount: ev.orphanedActionCount
        };
      })
      .filter((row) => (verdictFilter ? row.verdict === verdictFilter : true))
      .sort((a, b) => a.readinessScore - b.readinessScore)
      .slice(0, maxRecords);

    const breachedCount = rows.filter((r) => r.postmortemSlaBreached).length;

    return {
      ok: true,
      tool,
      summary: `Audited ${rows.length} incident(s) for ${filterKey}: ${breachedCount} postmortem 48h SLA breach(es) detected.`,
      reasoningTrace: [
        `1. Scanned ${matching.length} active incident(s) matching scope "${filterKey}".`,
        `2. Evaluated 48-hour blameless postmortem SLA timers and Confluence draft publication state.`,
        `3. Ranked incidents by lowest SRE readiness score and orphaned Teamwork Graph action items.`,
        `4. Identified ${breachedCount} breached SLA(s) and ${rows.filter((r) => r.verdict === 'INCIDENT_BLOCKED').length} blocked incident(s).`,
        `5. Returned prioritized triage table.`
      ],
      citations: {
        jiraKeys: rows.map((r) => r.jiraIssueKey),
        confluenceIds: rows.map((r) => r.postmortemPageId),
        teamworkGraphNodes: matching.map((m) => m.serviceGraphNodeId)
      },
      data: {
        rows,
        breachedCount
      }
    };
  }

  // record-commander-attestation
  const key = typeof args.incidentOrIssueKey === 'string' ? args.incidentOrIssueKey : 'INC-401';
  const incident = findIncidentByKeyOrId(incidents, key);
  const existingLedger = ledgers[incident.incidentId] ?? [];
  const evaluation = evaluateIncidentReadiness(incident, existingLedger);
  const verdict = String(args.verdict ?? 'REVIEW_REQUIRED').toUpperCase() as ReadinessVerdict;

  const appended = appendAttestationEntry(
    incident,
    evaluation,
    existingLedger,
    {
      verdict,
      attesterId: String(args.attesterId ?? ''),
      attesterName: String(args.attesterName ?? ''),
      attesterRole: typeof args.attesterRole === 'string' ? args.attesterRole : 'Incident Commander',
      rationale: String(args.rationale ?? '')
    },
    nowIso
  );

  if (!appended.ok) {
    return {
      ok: false,
      tool,
      summary: appended.error ?? 'Attestation rejected by governance guard.',
      error: appended.error,
      reasoningTrace: [
        `1. Loaded incident ${incident.jiraIssueKey} and current ledger (${existingLedger.length} entries).`,
        `2. Checked non-commander separation of duties against on-call responder ${incident.onCallResponder.graphNodeId}.`,
        `3. Rejected invalid attestation attempt: ${appended.error}.`,
        `4. Preserved existing SHA-256 hash chain unmodified.`,
        `5. Returned governance rejection notice.`
      ],
      citations: {
        jiraKeys: [incident.jiraIssueKey],
        confluenceIds: [incident.runbook.pageId, incident.postmortem.pageId],
        teamworkGraphNodes: [incident.onCallResponder.graphNodeId, incident.incidentCommander.graphNodeId]
      },
      data: {
        verification: appended.verification,
        ledger: existingLedger
      }
    };
  }

  ledgers[incident.incidentId] = appended.ledger;
  const latest = appended.ledger[appended.ledger.length - 1];

  return {
    ok: true,
    tool,
    summary: `Recorded SHA-256 attestation #${latest.seq} (${latest.verdict}) by ${latest.attesterName} on ${incident.jiraIssueKey}.`,
    reasoningTrace: [
      `1. Loaded incident ${incident.jiraIssueKey} and verified existing SHA-256 chain.`,
      `2. Validated attester ${latest.attesterId} is independent of on-call responder ${incident.onCallResponder.accountId}.`,
      `3. Computed FIPS 180-4 SHA-256 entry hash ${latest.entryHash.slice(0, 16)}… chained to ${latest.prevHash.slice(0, 12)}….`,
      `4. Appended attestation #${latest.seq} to ledger.`,
      `5. Returned updated verification state.`
    ],
    citations: {
      jiraKeys: [incident.jiraIssueKey],
      confluenceIds: [incident.runbook.pageId, incident.postmortem.pageId],
      teamworkGraphNodes: [incident.serviceGraphNodeId, incident.incidentCommander.graphNodeId]
    },
    data: {
      verification: appended.verification,
      ledger: appended.ledger
    }
  };
}
