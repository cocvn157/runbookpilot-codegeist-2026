import { verifyLedgerChain } from './attestationLedger';
import type {
  AttestationLedgerEntry,
  GateFinding,
  GateStatus,
  IncidentEvaluation,
  IncidentRecord,
  ReadinessVerdict
} from '../types';

const UNSAFE_COMMAND_PATTERNS: Array<{ pattern: RegExp; label: string }> = [
  { pattern: /\bflushall\b/i, label: 'flushall' },
  { pattern: /\bdrop\s+table\b/i, label: 'DROP TABLE' },
  { pattern: /--force\s+--all\b/i, label: '--force --all' },
  { pattern: /\brm\s+-rf\b/i, label: 'rm -rf' },
  { pattern: /--no-rate-limit\b/i, label: '--no-rate-limit' }
];

export function detectUnsafeRollbackFlags(command: string, existingFlags: string[]): string[] {
  const detected = new Set<string>(existingFlags);
  for (const rule of UNSAFE_COMMAND_PATTERNS) {
    if (rule.pattern.test(command)) {
      detected.add(rule.label);
    }
  }
  return Array.from(detected);
}

function clampScore(value: number, max: number): number {
  return Math.max(0, Math.min(max, Math.round(value)));
}

export function evaluateIncidentReadiness(
  incident: IncidentRecord,
  ledger: AttestationLedgerEntry[] = []
): IncidentEvaluation {
  const gates: GateFinding[] = [];
  const blockingReasons: string[] = [];

  // Gate 1: Confluence Runbook Drift vs Production Deployments (20 pts)
  const { daysSinceVerified, commitsSinceRunbookUpdate, staleStepCount, pageId, latestDeploymentSha } =
    incident.runbook;
  const agePenalty = daysSinceVerified <= 30 ? 0 : daysSinceVerified <= 60 ? 4 : 8;
  const commitPenalty = commitsSinceRunbookUpdate <= 15 ? 0 : commitsSinceRunbookUpdate <= 30 ? 3 : 5;
  const stepPenalty = staleStepCount * 3;
  const driftScore = clampScore(20 - agePenalty - commitPenalty - stepPenalty, 20);
  const driftIndexPct = clampScore(
    Math.min(100, daysSinceVerified * 0.55 + commitsSinceRunbookUpdate * 0.8 + staleStepCount * 12),
    100
  );

  let driftStatus: GateStatus = 'PASS';
  if (daysSinceVerified > 60 || staleStepCount >= 2 || commitsSinceRunbookUpdate > 30) {
    driftStatus = 'FAIL';
    blockingReasons.push(
      `Runbook ${pageId} drifted ${daysSinceVerified}d (${commitsSinceRunbookUpdate} commits behind ${latestDeploymentSha}, ${staleStepCount} stale steps).`
    );
  } else if (daysSinceVerified > 30 || staleStepCount > 0 || commitsSinceRunbookUpdate > 15) {
    driftStatus = 'WARN';
  }

  gates.push({
    key: 'RUNBOOK_DRIFT',
    label: 'Confluence Runbook Drift',
    status: driftStatus,
    score: driftScore,
    maxScore: 20,
    summary:
      driftStatus === 'PASS'
        ? `${pageId} verified ${daysSinceVerified}d ago (${commitsSinceRunbookUpdate} commits, 0 stale steps).`
        : `${pageId} verification age ${daysSinceVerified}d, ${commitsSinceRunbookUpdate} commits behind deploy ${latestDeploymentSha}, ${staleStepCount} stale step(s).`,
    citationIds: [pageId, latestDeploymentSha]
  });

  // Gate 2: Blameless Postmortem 48h SLA Compliance (20 pts)
  const {
    pageId: postmortemPageId,
    draftCreated,
    published,
    blamelessCheckPassed,
    slaTargetHours,
    hoursElapsed
  } = incident.postmortem;
  const hoursRemaining = Number((slaTargetHours - hoursElapsed).toFixed(1));
  const postmortemSlaBreached = !published && hoursElapsed > slaTargetHours;

  let slaStatus: GateStatus = 'PASS';
  let slaScore = 20;
  if (!draftCreated || !blamelessCheckPassed || postmortemSlaBreached) {
    slaStatus = 'FAIL';
    slaScore = postmortemSlaBreached ? 4 : 8;
    if (postmortemSlaBreached) {
      blockingReasons.push(
        `Postmortem ${postmortemPageId} breached ${slaTargetHours}h SLA (${hoursElapsed}h elapsed, unpublished).`
      );
    } else if (!draftCreated) {
      blockingReasons.push(`Postmortem draft ${postmortemPageId} has not been created.`);
    } else {
      blockingReasons.push(`Postmortem ${postmortemPageId} failed blameless language review.`);
    }
  } else if (!published) {
    slaStatus = 'WARN';
    slaScore = hoursRemaining <= 6 ? 12 : 15;
  }

  gates.push({
    key: 'POSTMORTEM_SLA',
    label: 'Blameless Postmortem 48h SLA',
    status: slaStatus,
    score: slaScore,
    maxScore: 20,
    summary: published
      ? `${postmortemPageId} published at ${hoursElapsed}h (within ${slaTargetHours}h SLA, blameless verified).`
      : postmortemSlaBreached
        ? `${postmortemPageId} SLA breached by ${Math.abs(hoursRemaining)}h (${hoursElapsed}h / ${slaTargetHours}h).`
        : `${postmortemPageId} draft open at ${hoursElapsed}h (${hoursRemaining}h remaining before ${slaTargetHours}h SLA).`,
    citationIds: [postmortemPageId]
  });

  // Gate 3: Action-Item Owner & Teamwork Graph Link Integrity (15 pts)
  const totalActions = incident.actionItems.length;
  const linkedActions = incident.actionItems.filter(
    (item) => Boolean(item.ownerAccountId) && Boolean(item.serviceGraphNodeId)
  );
  const orphanedActionCount = totalActions - linkedActions.length;
  const actionItemCoveragePct =
    totalActions === 0 ? 100 : Math.round((linkedActions.length / totalActions) * 100);
  const criticalOrphan = incident.actionItems.some(
    (item) => item.critical && (!item.ownerAccountId || !item.serviceGraphNodeId)
  );

  let graphStatus: GateStatus = 'PASS';
  let graphScore = 15;
  if (criticalOrphan) {
    graphStatus = 'FAIL';
    graphScore = clampScore((linkedActions.length / Math.max(1, totalActions)) * 12, 15);
    blockingReasons.push(
      `Critical action item lacks assigned owner or Teamwork Graph service link (${orphanedActionCount}/${totalActions} orphaned).`
    );
  } else if (orphanedActionCount > 0) {
    graphStatus = 'WARN';
    graphScore = clampScore((linkedActions.length / Math.max(1, totalActions)) * 14, 15);
  }

  gates.push({
    key: 'GRAPH_ACTION_INTEGRITY',
    label: 'Action-Item & Teamwork Graph Links',
    status: graphStatus,
    score: graphScore,
    maxScore: 15,
    summary:
      orphanedActionCount === 0
        ? `All ${totalActions}/${totalActions} action items assigned and linked to ${incident.serviceGraphNodeId}.`
        : `${linkedActions.length}/${totalActions} action items linked (${orphanedActionCount} missing owner or Teamwork Graph edge).`,
    citationIds: [incident.serviceGraphNodeId, incident.teamGraphNodeId]
  });

  // Gate 4: Rollback Command Safety Dry-Run (20 pts)
  const allFlags = new Set<string>();
  let failedDryRuns = 0;
  for (const step of incident.runbook.steps) {
    const flags = detectUnsafeRollbackFlags(step.command, step.unsafeFlagsDetected);
    for (const flag of flags) allFlags.add(flag);
    if (!step.dryRunPassed || flags.length > 0) {
      failedDryRuns += 1;
    }
  }
  const unsafeRollbackFlags = Array.from(allFlags);
  const rollbackDryRunPassed = failedDryRuns === 0 && unsafeRollbackFlags.length === 0;

  let rollbackStatus: GateStatus = 'PASS';
  let rollbackScore = 20;
  if (!rollbackDryRunPassed) {
    rollbackStatus = 'FAIL';
    rollbackScore = clampScore(20 - failedDryRuns * 7 - unsafeRollbackFlags.length * 4, 20);
    blockingReasons.push(
      `Rollback dry-run failed on ${failedDryRuns} step(s)${
        unsafeRollbackFlags.length > 0
          ? ` with unsafe flags: ${unsafeRollbackFlags.join(', ')}`
          : ''
      }.`
    );
  }

  gates.push({
    key: 'ROLLBACK_SAFETY',
    label: 'Rollback Command Safety Dry-Run',
    status: rollbackStatus,
    score: rollbackScore,
    maxScore: 20,
    summary: rollbackDryRunPassed
      ? `All ${incident.runbook.steps.length} rollback steps passed dry-run with zero destructive flags.`
      : `${failedDryRuns}/${incident.runbook.steps.length} step(s) blocked dry-run${
          unsafeRollbackFlags.length > 0 ? ` (${unsafeRollbackFlags.join(', ')})` : ''
        }.`,
    citationIds: [incident.runbook.pageId, incident.jiraIssueKey]
  });

  // Gate 5: Multi-Responder Quorum & Non-Commander Solo-Close Guard (15 pts)
  const responderEqualsCommander =
    incident.onCallResponder.accountId === incident.incidentCommander.accountId;
  const soloCloseAttempted = incident.responderAttemptedSoloClose && !incident.commanderAttested;
  const requiresDualSignoff = incident.severity === 'SEV-1';
  const quorumSatisfied =
    !responderEqualsCommander &&
    incident.commanderAttested &&
    (!requiresDualSignoff || incident.serviceOwnerAttested);

  const responderSoloCloseBlocked =
    responderEqualsCommander || soloCloseAttempted || (requiresDualSignoff && !incident.commanderAttested);

  let quorumStatus: GateStatus = 'PASS';
  let quorumScore = 15;
  if (responderEqualsCommander || soloCloseAttempted) {
    quorumStatus = 'FAIL';
    quorumScore = 3;
    blockingReasons.push(
      `Non-commander guard active: on-call responder ${incident.onCallResponder.displayName} cannot solo-close ${incident.severity} action items.`
    );
  } else if (!quorumSatisfied) {
    quorumStatus = requiresDualSignoff ? 'FAIL' : 'WARN';
    quorumScore = incident.serviceOwnerAttested ? 9 : 6;
    if (requiresDualSignoff) {
      blockingReasons.push(
        `SEV-1 quorum requires independent Incident Commander (${incident.incidentCommander.displayName}) + Service Owner (${incident.serviceOwner.displayName}).`
      );
    }
  }

  gates.push({
    key: 'COMMANDER_QUORUM',
    label: 'Responder vs Commander Quorum',
    status: quorumStatus,
    score: quorumScore,
    maxScore: 15,
    summary: quorumSatisfied
      ? `Independent Incident Commander (${incident.incidentCommander.displayName}) & Service Owner (${incident.serviceOwner.displayName}) attested.`
      : soloCloseAttempted
        ? `Solo-close blocked for on-call responder ${incident.onCallResponder.displayName}; awaiting independent Incident Commander.`
        : `Awaiting independent Incident Commander attestation (${incident.incidentCommander.displayName}).`,
    citationIds: [
      incident.onCallResponder.graphNodeId,
      incident.serviceOwner.graphNodeId,
      incident.incidentCommander.graphNodeId
    ]
  });

  // Gate 6: SHA-256 Commander Attestation Ledger Integrity (10 pts)
  const ledgerCheck = verifyLedgerChain(ledger);
  const hasCommanderEntry = ledger.some(
    (entry) =>
      entry.attesterId !== incident.onCallResponder.accountId &&
      entry.verdict === 'RUNBOOK_VERIFIED'
  );

  let ledgerStatus: GateStatus = 'PASS';
  let ledgerScore = 10;
  if (!ledgerCheck.valid) {
    ledgerStatus = 'FAIL';
    ledgerScore = 0;
    blockingReasons.push(`Attestation ledger tamper detected at sequence #${ledgerCheck.brokenAtSeq}.`);
  } else if (ledger.length === 0 || (!hasCommanderEntry && !incident.commanderAttested)) {
    ledgerStatus = 'WARN';
    ledgerScore = 6;
  }

  gates.push({
    key: 'ATTESTATION_LEDGER',
    label: 'SHA-256 Attestation Ledger',
    status: ledgerStatus,
    score: ledgerScore,
    maxScore: 10,
    summary: !ledgerCheck.valid
      ? `Ledger integrity broken at seq #${ledgerCheck.brokenAtSeq}: ${ledgerCheck.reason}`
      : hasCommanderEntry
        ? `${ledgerCheck.entryCount} SHA-256 hash-chained attestation(s) verified (${ledgerCheck.latestHash.slice(0, 12)}…).`
        : `${ledgerCheck.entryCount} intake/review record(s) verified; awaiting final RUNBOOK_VERIFIED attestation.`,
    citationIds: [incident.jiraIssueKey]
  });

  const readinessScore = clampScore(
    gates.reduce((sum, gate) => sum + gate.score, 0),
    100
  );

  const failCount = gates.filter((g) => g.status === 'FAIL').length;
  const warnCount = gates.filter((g) => g.status === 'WARN').length;

  let verdict: ReadinessVerdict = 'RUNBOOK_VERIFIED';
  if (failCount > 0 || readinessScore < 65) {
    verdict = 'INCIDENT_BLOCKED';
  } else if (warnCount > 0 || readinessScore < 85) {
    verdict = 'REVIEW_REQUIRED';
  }

  return {
    incidentId: incident.incidentId,
    jiraIssueKey: incident.jiraIssueKey,
    readinessScore,
    verdict,
    driftIndexPct,
    postmortemHoursRemaining: hoursRemaining,
    postmortemSlaBreached,
    actionItemCoveragePct,
    orphanedActionCount,
    rollbackDryRunPassed,
    unsafeRollbackFlags,
    responderSoloCloseBlocked,
    blockingReasons,
    gates
  };
}
