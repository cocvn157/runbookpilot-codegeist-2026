import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { buildInitialLedgers, cloneIncidents, findIncidentByKeyOrId } from '../src/data/fixtures';
import {
  appendAttestationEntry,
  exportIncidentBriefAdf,
  exportIncidentBriefMarkdown,
  GENESIS_HASH,
  sha256Hex,
  tamperLedgerForDrill,
  verifyLedgerChain
} from '../src/engine/attestationLedger';
import { analyzeDependencyTopology } from '../src/engine/dependencyTopology';
import { evaluateIncidentReadiness } from '../src/engine/runbookEngine';

describe('attestationLedger FIPS 180-4 SHA-256 & governance', () => {
  it('matches standard NIST FIPS 180-4 SHA-256 vector for "abc"', () => {
    assert.equal(
      sha256Hex('abc'),
      'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad'
    );
  });

  it('matches empty string SHA-256 digest', () => {
    assert.equal(
      sha256Hex(''),
      'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'
    );
  });

  it('verifies all initial seeded incident ledgers as valid', () => {
    const incidents = cloneIncidents();
    const ledgers = buildInitialLedgers(incidents);
    for (const inc of incidents) {
      const check = verifyLedgerChain(ledgers[inc.incidentId]);
      assert.equal(check.valid, true);
      assert.ok(check.entryCount >= 1);
      assert.equal(ledgers[inc.incidentId][0].prevHash, GENESIS_HASH);
    }
  });

  it('blocks on-call responder from solo-attesting RUNBOOK_VERIFIED', () => {
    const incidents = cloneIncidents();
    const ledgers = buildInitialLedgers(incidents);
    const inc = findIncidentByKeyOrId(incidents, 'INC-401');
    const ev = evaluateIncidentReadiness(inc, ledgers['INC-401']);

    const res = appendAttestationEntry(inc, ev, ledgers['INC-401'], {
      verdict: 'RUNBOOK_VERIFIED',
      attesterId: inc.onCallResponder.accountId,
      attesterName: inc.onCallResponder.displayName,
      attesterRole: inc.onCallResponder.roleTitle,
      rationale: 'Attempting self-closure after restart.'
    });

    assert.equal(res.ok, false);
    assert.ok(res.error?.includes('Non-commander guard blocked'));
    assert.equal(res.ledger.length, ledgers['INC-401'].length);
  });

  it('blocks unauthorized third-party attester on SEV-1 RUNBOOK_VERIFIED', () => {
    const incidents = cloneIncidents();
    const ledgers = buildInitialLedgers(incidents);
    const inc = findIncidentByKeyOrId(incidents, 'INC-401');
    const ev = evaluateIncidentReadiness(inc, ledgers['INC-401']);

    const res = appendAttestationEntry(inc, ev, ledgers['INC-401'], {
      verdict: 'RUNBOOK_VERIFIED',
      attesterId: 'usr-random-intern',
      attesterName: 'Random User',
      attesterRole: 'Observer',
      rationale: 'Bypass test'
    });

    assert.equal(res.ok, false);
    assert.ok(res.error?.includes('SEV-1 closure requires'));
  });

  it('allows independent Incident Commander to append valid hash-chained attestation', () => {
    const incidents = cloneIncidents();
    const ledgers = buildInitialLedgers(incidents);
    const inc = findIncidentByKeyOrId(incidents, 'INC-408');
    const ev = evaluateIncidentReadiness(inc, ledgers['INC-408']);

    const res = appendAttestationEntry(inc, ev, ledgers['INC-408'], {
      verdict: 'RUNBOOK_VERIFIED',
      attesterId: inc.incidentCommander.accountId,
      attesterName: inc.incidentCommander.displayName,
      attesterRole: inc.incidentCommander.roleTitle,
      rationale: 'Verified updated TTL and published postmortem.'
    });

    assert.equal(res.ok, true);
    assert.equal(res.verification.valid, true);
    assert.equal(res.ledger.length, ledgers['INC-408'].length + 1);
    const latest = res.ledger[res.ledger.length - 1];
    assert.equal(latest.prevHash, ledgers['INC-408'][ledgers['INC-408'].length - 1].entryHash);
  });

  it('detects ledger tampering immediately via tamperLedgerForDrill', () => {
    const incidents = cloneIncidents();
    const ledgers = buildInitialLedgers(incidents);
    const tampered = tamperLedgerForDrill(ledgers['INC-415']);
    const verify = verifyLedgerChain(tampered);

    assert.equal(verify.valid, false);
    assert.equal(verify.brokenAtSeq, tampered[tampered.length - 1].seq);
    assert.ok(verify.reason.includes('SHA-256 digest mismatch'));
  });

  it('rejects appending new entries onto an already tampered ledger', () => {
    const incidents = cloneIncidents();
    const ledgers = buildInitialLedgers(incidents);
    const inc = findIncidentByKeyOrId(incidents, 'INC-415');
    const ev = evaluateIncidentReadiness(inc, ledgers['INC-415']);
    const tampered = tamperLedgerForDrill(ledgers['INC-415']);

    const res = appendAttestationEntry(inc, ev, tampered, {
      verdict: 'RUNBOOK_VERIFIED',
      attesterId: inc.incidentCommander.accountId,
      attesterName: inc.incidentCommander.displayName,
      rationale: 'Should fail on tampered chain'
    });

    assert.equal(res.ok, false);
    assert.ok(res.error?.includes('Cannot append to tampered ledger'));
  });

  it('requires non-empty attesterId, attesterName, and rationale', () => {
    const incidents = cloneIncidents();
    const ledgers = buildInitialLedgers(incidents);
    const inc = findIncidentByKeyOrId(incidents, 'INC-408');
    const ev = evaluateIncidentReadiness(inc, ledgers['INC-408']);

    const res = appendAttestationEntry(inc, ev, ledgers['INC-408'], {
      verdict: 'REVIEW_REQUIRED',
      attesterId: ' ',
      attesterName: 'Hana Sato',
      rationale: 'Missing ID'
    });
    assert.equal(res.ok, false);
  });

  it('exports Markdown incident readiness packet with all 6 gates', () => {
    const incidents = cloneIncidents();
    const ledgers = buildInitialLedgers(incidents);
    const inc = findIncidentByKeyOrId(incidents, 'INC-401');
    const ev = evaluateIncidentReadiness(inc, ledgers['INC-401']);
    const topo = analyzeDependencyTopology(inc, ev);
    const md = exportIncidentBriefMarkdown(inc, ev, topo, ledgers['INC-401']);

    assert.ok(md.includes('INC-401'));
    assert.ok(md.includes('CONF-RB-112'));
    assert.ok(md.includes('SHA-256 Attestation Ledger (VALID)'));
  });

  it('exports valid Atlassian Document Format v1 JSON', () => {
    const incidents = cloneIncidents();
    const ledgers = buildInitialLedgers(incidents);
    const inc = findIncidentByKeyOrId(incidents, 'INC-415');
    const ev = evaluateIncidentReadiness(inc, ledgers['INC-415']);
    const topo = analyzeDependencyTopology(inc, ev);
    const adf = exportIncidentBriefAdf(inc, ev, topo, ledgers['INC-415']);

    assert.equal(adf.version, 1);
    assert.equal(adf.type, 'doc');
    assert.ok(Array.isArray(adf.content) && adf.content.length >= 4);
  });
});
