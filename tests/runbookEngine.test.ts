import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { buildInitialLedgers, cloneIncidents, findIncidentByKeyOrId } from '../src/data/fixtures';
import { detectUnsafeRollbackFlags, evaluateIncidentReadiness } from '../src/engine/runbookEngine';

describe('runbookEngine 6-gate evaluation', () => {
  it('evaluates INC-401 as INCIDENT_BLOCKED with all expected critical blockers', () => {
    const incidents = cloneIncidents();
    const ledgers = buildInitialLedgers(incidents);
    const inc = findIncidentByKeyOrId(incidents, 'INC-401');
    const ev = evaluateIncidentReadiness(inc, ledgers['INC-401']);

    assert.equal(ev.verdict, 'INCIDENT_BLOCKED');
    assert.ok(ev.readinessScore < 65);
    assert.equal(ev.postmortemSlaBreached, true);
    assert.equal(ev.rollbackDryRunPassed, false);
    assert.equal(ev.responderSoloCloseBlocked, true);
    assert.equal(ev.orphanedActionCount, 1);
    assert.ok(ev.unsafeRollbackFlags.includes('flushall'));
    assert.ok(ev.unsafeRollbackFlags.includes('--force --all'));
    assert.equal(ev.gates.length, 6);
  });

  it('evaluates INC-415 as RUNBOOK_VERIFIED with high score and zero blockers', () => {
    const incidents = cloneIncidents();
    const ledgers = buildInitialLedgers(incidents);
    const inc = findIncidentByKeyOrId(incidents, 'INC-415');
    const ev = evaluateIncidentReadiness(inc, ledgers['INC-415']);

    assert.equal(ev.verdict, 'RUNBOOK_VERIFIED');
    assert.equal(ev.readinessScore, 100);
    assert.equal(ev.blockingReasons.length, 0);
    assert.equal(ev.rollbackDryRunPassed, true);
    assert.equal(ev.postmortemSlaBreached, false);
    assert.equal(ev.responderSoloCloseBlocked, false);
    assert.equal(ev.actionItemCoveragePct, 100);
  });

  it('evaluates INC-408 as REVIEW_REQUIRED while awaiting commander attestation', () => {
    const incidents = cloneIncidents();
    const ledgers = buildInitialLedgers(incidents);
    const inc = findIncidentByKeyOrId(incidents, 'INC-408');
    const ev = evaluateIncidentReadiness(inc, ledgers['INC-408']);

    assert.equal(ev.verdict, 'REVIEW_REQUIRED');
    assert.ok(ev.readinessScore >= 65 && ev.readinessScore < 95);
    assert.equal(ev.postmortemSlaBreached, false);
    assert.ok(ev.postmortemHoursRemaining > 0);
    assert.equal(ev.rollbackDryRunPassed, true);
  });

  it('evaluates INC-422 as INCIDENT_BLOCKED due to unthrottled DLQ replay and SEV-1 quorum', () => {
    const incidents = cloneIncidents();
    const ledgers = buildInitialLedgers(incidents);
    const inc = findIncidentByKeyOrId(incidents, 'INC-422');
    const ev = evaluateIncidentReadiness(inc, ledgers['INC-422']);

    assert.equal(ev.verdict, 'INCIDENT_BLOCKED');
    assert.equal(ev.rollbackDryRunPassed, false);
    assert.ok(ev.unsafeRollbackFlags.includes('--no-rate-limit'));
    assert.equal(ev.postmortemHoursRemaining, 4);
  });

  it('detects unsafe destructive CLI flags across patterns', () => {
    const flags = detectUnsafeRollbackFlags(
      'psql -c "DROP TABLE sessions" && rm -rf /var/tmp/cache && redis-cli flushall',
      []
    );
    assert.ok(flags.includes('DROP TABLE'));
    assert.ok(flags.includes('rm -rf'));
    assert.ok(flags.includes('flushall'));
  });

  it('keeps safe dry-run commands clean', () => {
    const flags = detectUnsafeRollbackFlags(
      'kubectl rollout undo deploy/api -n prod --dry-run=server',
      []
    );
    assert.equal(flags.length, 0);
  });

  it('flags RUNBOOK_DRIFT as WARN when verification age is 31-60 days and 1 stale step', () => {
    const incidents = cloneIncidents();
    const inc = findIncidentByKeyOrId(incidents, 'INC-408');
    const ev = evaluateIncidentReadiness(inc, []);
    const driftGate = ev.gates.find((g) => g.key === 'RUNBOOK_DRIFT');
    assert.equal(driftGate?.status, 'WARN');
  });

  it('flags RUNBOOK_DRIFT as FAIL when verification age > 60 days', () => {
    const incidents = cloneIncidents();
    const inc = findIncidentByKeyOrId(incidents, 'INC-401');
    const ev = evaluateIncidentReadiness(inc, []);
    const driftGate = ev.gates.find((g) => g.key === 'RUNBOOK_DRIFT');
    assert.equal(driftGate?.status, 'FAIL');
  });

  it('marks POSTMORTEM_SLA as FAIL if blameless check failed even under 48h', () => {
    const incidents = cloneIncidents();
    const inc = findIncidentByKeyOrId(incidents, 'INC-415');
    inc.postmortem.blamelessCheckPassed = false;
    const ev = evaluateIncidentReadiness(inc, []);
    const pmGate = ev.gates.find((g) => g.key === 'POSTMORTEM_SLA');
    assert.equal(pmGate?.status, 'FAIL');
  });

  it('blocks solo-close if onCallResponder accountId matches incidentCommander accountId', () => {
    const incidents = cloneIncidents();
    const inc = findIncidentByKeyOrId(incidents, 'INC-415');
    inc.incidentCommander.accountId = inc.onCallResponder.accountId;
    const ev = evaluateIncidentReadiness(inc, []);
    assert.equal(ev.responderSoloCloseBlocked, true);
    const quorumGate = ev.gates.find((g) => g.key === 'COMMANDER_QUORUM');
    assert.equal(quorumGate?.status, 'FAIL');
  });

  it('computes 100% action-item coverage when actionItems array is empty', () => {
    const incidents = cloneIncidents();
    const inc = findIncidentByKeyOrId(incidents, 'INC-415');
    inc.actionItems = [];
    const ev = evaluateIncidentReadiness(inc, []);
    assert.equal(ev.actionItemCoveragePct, 100);
    assert.equal(ev.orphanedActionCount, 0);
  });

  it('resolves incidents by jiraIssueKey or serviceId case-insensitively', () => {
    const incidents = cloneIncidents();
    assert.equal(findIncidentByKeyOrId(incidents, 'inc-408').incidentId, 'INC-408');
    assert.equal(findIncidentByKeyOrId(incidents, 'svc-catalog-search').incidentId, 'INC-415');
    assert.equal(findIncidentByKeyOrId(incidents, 'UNKNOWN-KEY').incidentId, 'INC-401');
  });
});
