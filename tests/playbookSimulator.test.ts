import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { buildInitialLedgers, cloneIncidents, findIncidentByKeyOrId } from '../src/data/fixtures';
import { simulateRemediationPlaybook } from '../src/engine/playbookSimulator';
import { evaluateIncidentReadiness } from '../src/engine/runbookEngine';

describe('playbookSimulator non-destructive What-If checks', () => {
  it('does not mutate the source IncidentRecord when simulating remediation', () => {
    const incidents = cloneIncidents();
    const inc = findIncidentByKeyOrId(incidents, 'INC-401');
    const beforeSnapshot = JSON.stringify(inc);

    const sim = simulateRemediationPlaybook(inc, {
      markRunbookVerifiedToday: true,
      publishPostmortemNow: true,
      assignMissingActionOwners: true,
      sanitizeRollbackCommands: true,
      assignIndependentCommander: true
    });

    assert.equal(JSON.stringify(inc), beforeSnapshot);
    assert.equal(sim.after.readinessScore, 100);
    assert.equal(sim.after.verdict, 'RUNBOOK_VERIFIED');
    assert.ok(sim.scoreDelta > 50);
    assert.equal(sim.verdictChanged, true);
  });

  it('patches partial stale steps cleanly without resetting daysSinceVerified', () => {
    const incidents = cloneIncidents();
    const inc = findIncidentByKeyOrId(incidents, 'INC-401');
    const sim = simulateRemediationPlaybook(inc, { patchStaleStepsCount: 2 });

    assert.ok(sim.after.readinessScore > sim.before.readinessScore);
    assert.ok(sim.appliedActions.some((a) => a.includes('Patched 2 stale runbook step')));
  });

  it('resets drift counters to 0 when markRunbookVerifiedToday is true', () => {
    const incidents = cloneIncidents();
    const inc = findIncidentByKeyOrId(incidents, 'INC-401');
    const sim = simulateRemediationPlaybook(inc, { markRunbookVerifiedToday: true });
    const driftGate = sim.after.gates.find((g) => g.key === 'RUNBOOK_DRIFT');

    assert.equal(driftGate?.status, 'PASS');
    assert.equal(driftGate?.score, 20);
  });

  it('locks postmortem 48h SLA when publishPostmortemNow is true', () => {
    const incidents = cloneIncidents();
    const inc = findIncidentByKeyOrId(incidents, 'INC-401');
    const sim = simulateRemediationPlaybook(inc, { publishPostmortemNow: true });
    const pmGate = sim.after.gates.find((g) => g.key === 'POSTMORTEM_SLA');

    assert.equal(pmGate?.status, 'PASS');
    assert.equal(sim.after.postmortemSlaBreached, false);
  });

  it('clamps slaClockDeltaHours within [-12, +24]', () => {
    const incidents = cloneIncidents();
    const inc = findIncidentByKeyOrId(incidents, 'INC-408');
    const sim = simulateRemediationPlaybook(inc, { slaClockDeltaHours: 200 });
    // Original 31h - 24h clamped = 7h elapsed => 41h remaining
    assert.equal(sim.after.postmortemHoursRemaining, 41);
  });

  it('binds orphaned action items to Service Owner and Teamwork Graph node', () => {
    const incidents = cloneIncidents();
    const inc = findIncidentByKeyOrId(incidents, 'INC-401');
    const sim = simulateRemediationPlaybook(inc, { assignMissingActionOwners: true });

    assert.equal(sim.after.orphanedActionCount, 0);
    assert.equal(sim.after.actionItemCoveragePct, 100);
  });

  it('sanitizes destructive rollback commands so dry-run passes', () => {
    const incidents = cloneIncidents();
    const inc = findIncidentByKeyOrId(incidents, 'INC-401');
    const sim = simulateRemediationPlaybook(inc, { sanitizeRollbackCommands: true });

    assert.equal(sim.after.rollbackDryRunPassed, true);
    assert.equal(sim.after.unsafeRollbackFlags.length, 0);
  });

  it('sanitizes --no-rate-limit on INC-422', () => {
    const incidents = cloneIncidents();
    const inc = findIncidentByKeyOrId(incidents, 'INC-422');
    const sim = simulateRemediationPlaybook(inc, { sanitizeRollbackCommands: true });

    assert.equal(sim.after.rollbackDryRunPassed, true);
    assert.equal(sim.after.unsafeRollbackFlags.length, 0);
  });

  it('lifts INC-408 to RUNBOOK_VERIFIED when verified today, published, and commander assigned', () => {
    const incidents = cloneIncidents();
    const ledgers = buildInitialLedgers(incidents);
    const inc = findIncidentByKeyOrId(incidents, 'INC-408');
    const sim = simulateRemediationPlaybook(
      inc,
      {
        markRunbookVerifiedToday: true,
        publishPostmortemNow: true,
        assignIndependentCommander: true
      },
      ledgers['INC-408']
    );

    assert.equal(sim.after.verdict, 'RUNBOOK_VERIFIED');
    assert.equal(sim.after.readinessScore, 100);
  });

  it('produces zero score delta when empty simulation input is provided', () => {
    const incidents = cloneIncidents();
    const ledgers = buildInitialLedgers(incidents);
    const inc = findIncidentByKeyOrId(incidents, 'INC-401');
    const baseline = evaluateIncidentReadiness(inc, ledgers['INC-401']);
    const sim = simulateRemediationPlaybook(inc, {}, ledgers['INC-401']);

    assert.equal(sim.scoreDelta, 0);
    assert.equal(sim.after.readinessScore, baseline.readinessScore);
    assert.equal(sim.appliedActions.length, 0);
  });
});
