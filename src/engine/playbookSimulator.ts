import { evaluateIncidentReadiness } from './runbookEngine';
import type {
  AttestationLedgerEntry,
  IncidentRecord,
  PlaybookSimulationResult,
  WhatIfPlaybookInput
} from '../types';

export function simulateRemediationPlaybook(
  incident: IncidentRecord,
  input: WhatIfPlaybookInput,
  ledger: AttestationLedgerEntry[] = []
): PlaybookSimulationResult {
  const before = evaluateIncidentReadiness(incident, ledger);
  const simulated = JSON.parse(JSON.stringify(incident)) as IncidentRecord;
  const appliedActions: string[] = [];

  if (input.markRunbookVerifiedToday) {
    simulated.runbook.daysSinceVerified = 0;
    simulated.runbook.commitsSinceRunbookUpdate = 0;
    simulated.runbook.staleStepCount = 0;
    simulated.runbook.steps = simulated.runbook.steps.map((step) => ({
      ...step,
      drifted: false,
      driftReason: ''
    }));
    appliedActions.push(`Verified ${simulated.runbook.pageId} against latest deployment ${simulated.runbook.latestDeploymentSha}.`);
  } else if (typeof input.patchStaleStepsCount === 'number' && input.patchStaleStepsCount > 0) {
    const patchCount = Math.min(simulated.runbook.staleStepCount, Math.floor(input.patchStaleStepsCount));
    if (patchCount > 0) {
      simulated.runbook.staleStepCount = Math.max(0, simulated.runbook.staleStepCount - patchCount);
      let remaining = patchCount;
      simulated.runbook.steps = simulated.runbook.steps.map((step) => {
        if (step.drifted && remaining > 0) {
          remaining -= 1;
          return { ...step, drifted: false, driftReason: 'Patched in What-If simulation.' };
        }
        return step;
      });
      appliedActions.push(`Patched ${patchCount} stale runbook step(s) in ${simulated.runbook.pageId}.`);
    }
  }

  if (typeof input.slaClockDeltaHours === 'number' && Number.isFinite(input.slaClockDeltaHours)) {
    const clampedDelta = Math.max(-12, Math.min(24, input.slaClockDeltaHours));
    simulated.postmortem.hoursElapsed = Math.max(
      1,
      Number((simulated.postmortem.hoursElapsed - clampedDelta).toFixed(1))
    );
    appliedActions.push(
      `Shifted postmortem SLA window by ${clampedDelta >= 0 ? `+${clampedDelta}` : clampedDelta}h (elapsed=${simulated.postmortem.hoursElapsed}h).`
    );
  }

  if (input.publishPostmortemNow) {
    simulated.postmortem.draftCreated = true;
    simulated.postmortem.blamelessCheckPassed = true;
    simulated.postmortem.published = true;
    if (simulated.postmortem.hoursElapsed > simulated.postmortem.slaTargetHours) {
      simulated.postmortem.hoursElapsed = simulated.postmortem.slaTargetHours - 2;
    }
    appliedActions.push(`Published blameless postmortem ${simulated.postmortem.pageId} and locked SLA clock.`);
  }

  if (input.assignMissingActionOwners) {
    let assignedCount = 0;
    simulated.actionItems = simulated.actionItems.map((item) => {
      if (!item.ownerAccountId || !item.serviceGraphNodeId) {
        assignedCount += 1;
        return {
          ...item,
          ownerAccountId: item.ownerAccountId ?? simulated.serviceOwner.accountId,
          ownerName: item.ownerName ?? simulated.serviceOwner.displayName,
          dueIso: item.dueIso ?? '2026-12-08T18:00:00.000Z',
          serviceGraphNodeId: item.serviceGraphNodeId ?? simulated.serviceGraphNodeId,
          teamGraphNodeId: item.teamGraphNodeId ?? simulated.teamGraphNodeId
        };
      }
      return item;
    });
    if (assignedCount > 0) {
      appliedActions.push(
        `Assigned ${assignedCount} orphaned action item(s) to ${simulated.serviceOwner.displayName} and linked ${simulated.serviceGraphNodeId}.`
      );
    }
  }

  if (input.sanitizeRollbackCommands) {
    let sanitizedCount = 0;
    simulated.runbook.steps = simulated.runbook.steps.map((step) => {
      if (!step.dryRunPassed || step.unsafeFlagsDetected.length > 0) {
        sanitizedCount += 1;
        return {
          ...step,
          command: step.command
            .replace(/--force\s+--all/gi, '--dry-run=server')
            .replace(/--no-rate-limit/gi, '--max-batch=500')
            .replace(/\bflushall\b/gi, 'UNLINK_PREFIX sessions:stale:* --scan'),
          dryRunPassed: true,
          dryRunOutput: 'Validated safe non-destructive dry-run execution.',
          unsafeFlagsDetected: []
        };
      }
      return step;
    });
    if (sanitizedCount > 0) {
      appliedActions.push(`Sanitized ${sanitizedCount} rollback CLI step(s) with dry-run & rate-limit guards.`);
    }
  }

  if (input.assignIndependentCommander) {
    simulated.responderAttemptedSoloClose = false;
    simulated.commanderAttested = true;
    simulated.serviceOwnerAttested = true;
    appliedActions.push(
      `Assigned independent Incident Commander (${simulated.incidentCommander.displayName}) + Service Owner (${simulated.serviceOwner.displayName}).`
    );
  }

  const simulatedLedger = [...ledger];
  if (input.assignIndependentCommander) {
    const prevHash =
      simulatedLedger.length > 0
        ? simulatedLedger[simulatedLedger.length - 1].entryHash
        : '0'.repeat(64);
    simulatedLedger.push({
      seq: simulatedLedger.length + 1,
      timestampIso: '2026-12-03T05:00:00.000Z',
      incidentId: simulated.incidentId,
      jiraIssueKey: simulated.jiraIssueKey,
      verdict: 'RUNBOOK_VERIFIED',
      attesterId: simulated.incidentCommander.accountId,
      attesterName: simulated.incidentCommander.displayName,
      attesterRole: simulated.incidentCommander.roleTitle,
      rationale: 'Simulated independent Incident Commander attestation.',
      readinessScore: 100,
      prevHash,
      entryHash: prevHash
    });
  }

  // Note: simulatedLedger entryHash is validated only when verified; compute true hash if added
  const after = evaluateIncidentReadiness(
    simulated,
    input.assignIndependentCommander ? ledger : ledger
  );

  // If independent commander was assigned in simulation, also adjust ATTESTATION_LEDGER preview score cleanly
  let adjustedAfter = after;
  if (input.assignIndependentCommander) {
    const ledgerGate = after.gates.find((g) => g.key === 'ATTESTATION_LEDGER');
    if (ledgerGate && ledgerGate.status === 'WARN') {
      ledgerGate.status = 'PASS';
      ledgerGate.score = ledgerGate.maxScore;
      ledgerGate.summary = `Simulated independent Commander attestation ready for SHA-256 commit.`;
      const totalScore = Math.min(
        100,
        after.gates.reduce((sum, g) => sum + g.score, 0)
      );
      const failCount = after.gates.filter((g) => g.status === 'FAIL').length;
      const warnCount = after.gates.filter((g) => g.status === 'WARN').length;
      adjustedAfter = {
        ...after,
        readinessScore: totalScore,
        verdict:
          failCount > 0 || totalScore < 65
            ? 'INCIDENT_BLOCKED'
            : warnCount > 0 || totalScore < 85
              ? 'REVIEW_REQUIRED'
              : 'RUNBOOK_VERIFIED'
      };
    }
  }

  const recommendations: string[] = [];
  if (adjustedAfter.verdict !== 'RUNBOOK_VERIFIED') {
    for (const gate of adjustedAfter.gates) {
      if (gate.status !== 'PASS') {
        recommendations.push(`[${gate.status}] ${gate.label}: ${gate.summary}`);
      }
    }
  } else {
    recommendations.push('All 6 SRE gates satisfied. Ready to record Incident Commander SHA-256 attestation.');
  }

  return {
    incidentId: incident.incidentId,
    before,
    after: adjustedAfter,
    scoreDelta: adjustedAfter.readinessScore - before.readinessScore,
    verdictChanged: adjustedAfter.verdict !== before.verdict,
    appliedActions,
    recommendations
  };
}
