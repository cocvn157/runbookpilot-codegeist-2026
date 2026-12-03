import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { buildInitialLedgers, cloneIncidents } from '../src/data/fixtures';
import { dispatchMcpTool } from '../src/engine/mcpWorkbench';
import {
  auditRunbookDriftAction,
  recordCommanderAttestationAction,
  simulateRemediationPlaybookAction,
  verifyPostmortemSlaAction
} from '../src/index';

describe('MCP workbench, Rovo action handlers & safety invariants', () => {
  it('executes audit-runbook-drift with 5-step trace and citations', () => {
    const incidents = cloneIncidents();
    const ledgers = buildInitialLedgers(incidents);
    const res = dispatchMcpTool('audit-runbook-drift', { incidentOrIssueKey: 'INC-401' }, {
      incidents,
      ledgers
    });

    assert.equal(res.ok, true);
    assert.equal(res.reasoningTrace.length, 5);
    assert.ok(res.citations.jiraKeys.includes('INC-401'));
    assert.ok(res.citations.confluenceIds.includes('CONF-RB-112'));
    assert.ok(res.citations.teamworkGraphNodes.includes('tg:service:payments-edge'));
  });

  it('executes simulate-remediation-playbook non-destructively', () => {
    const incidents = cloneIncidents();
    const ledgers = buildInitialLedgers(incidents);
    const res = dispatchMcpTool(
      'simulate-remediation-playbook',
      {
        incidentOrIssueKey: 'INC-401',
        markRunbookVerifiedToday: true,
        publishPostmortemNow: true,
        assignMissingActionOwners: true,
        sanitizeRollbackCommands: true,
        assignIndependentCommander: true
      },
      { incidents, ledgers }
    );

    assert.equal(res.ok, true);
    const sim = res.data.simulation as { after: { readinessScore: number; verdict: string } };
    assert.equal(sim.after.readinessScore, 100);
    assert.equal(sim.after.verdict, 'RUNBOOK_VERIFIED');
  });

  it('executes verify-postmortem-sla and ranks breached incidents first', () => {
    const incidents = cloneIncidents();
    const ledgers = buildInitialLedgers(incidents);
    const res = dispatchMcpTool(
      'verify-postmortem-sla',
      { projectOrServiceKey: 'INC', maxRecords: 10 },
      { incidents, ledgers }
    );

    assert.equal(res.ok, true);
    assert.equal(res.data.breachedCount, 1);
    const rows = res.data.rows as Array<{ incidentId: string; readinessScore: number }>;
    assert.equal(rows.length, 4);
    assert.ok(rows[0].readinessScore <= rows[1].readinessScore);
  });

  it('filters verify-postmortem-sla by verdictFilter', () => {
    const incidents = cloneIncidents();
    const ledgers = buildInitialLedgers(incidents);
    const res = dispatchMcpTool(
      'verify-postmortem-sla',
      { projectOrServiceKey: 'INC', verdictFilter: 'RUNBOOK_VERIFIED' },
      { incidents, ledgers }
    );

    const rows = res.data.rows as Array<{ incidentId: string }>;
    assert.equal(rows.length, 1);
    assert.equal(rows[0].incidentId, 'INC-415');
  });

  it('blocks on-call solo attestation via record-commander-attestation MCP tool', () => {
    const incidents = cloneIncidents();
    const ledgers = buildInitialLedgers(incidents);
    const res = dispatchMcpTool(
      'record-commander-attestation',
      {
        incidentOrIssueKey: 'INC-401',
        verdict: 'RUNBOOK_VERIFIED',
        attesterId: 'usr-oncall-linh',
        attesterName: 'Linh Pham',
        rationale: 'Attempt solo closure via MCP'
      },
      { incidents, ledgers }
    );

    assert.equal(res.ok, false);
    assert.ok(res.error?.includes('Non-commander guard blocked'));
  });

  it('persists valid commander attestation via record-commander-attestation MCP tool', () => {
    const incidents = cloneIncidents();
    const ledgers = buildInitialLedgers(incidents);
    const res = dispatchMcpTool(
      'record-commander-attestation',
      {
        incidentOrIssueKey: 'INC-408',
        verdict: 'RUNBOOK_VERIFIED',
        attesterId: 'usr-ic-hana',
        attesterName: 'Hana Sato',
        attesterRole: 'Principal Incident Commander',
        rationale: 'Approved via MCP workbench.'
      },
      { incidents, ledgers }
    );

    assert.equal(res.ok, true);
    const verification = res.data.verification as { valid: boolean; entryCount: number };
    assert.equal(verification.valid, true);
    assert.equal(verification.entryCount, 2);
  });

  it('executes exported Forge Rovo action functions gracefully outside KVS runtime', async () => {
    const audit = await auditRunbookDriftAction({ payload: { incidentOrIssueKey: 'INC-401' } });
    assert.equal(audit.ok, true);

    const sim = await simulateRemediationPlaybookAction({
      payload: { incidentOrIssueKey: 'INC-422', sanitizeRollbackCommands: true }
    });
    assert.equal(sim.ok, true);

    const sla = await verifyPostmortemSlaAction({ payload: { projectOrServiceKey: 'INC' } });
    assert.equal(sla.ok, true);

    const blockedAttest = await recordCommanderAttestationAction({
      payload: {
        incidentOrIssueKey: 'INC-401',
        verdict: 'RUNBOOK_VERIFIED',
        attesterId: 'usr-oncall-linh',
        attesterName: 'Linh Pham',
        rationale: 'Solo close check'
      }
    });
    assert.equal(blockedAttest.ok, false);
  });

  it('contains zero forbidden provider secret prefixes across src, static, skills, and manifest', () => {
    const rootDir = path.resolve(__dirname, '..', '..');
    const forbiddenPrefixes = [
      ['wh', 'sec_'].join(''),
      ['sk', '_live_'].join(''),
      ['gh', 'p_'].join(''),
      ['AK', 'IA'].join(''),
      ['AI', 'za'].join('')
    ];
    const scanDirs = ['src', 'static/src', 'skills', 'manifest.yml'];

    const walk = (target: string): string[] => {
      if (!fs.existsSync(target)) return [];
      const stat = fs.statSync(target);
      if (stat.isFile()) return [target];
      return fs.readdirSync(target).flatMap((entry) => walk(path.join(target, entry)));
    };

    const files = scanDirs.flatMap((rel) => walk(path.join(rootDir, rel)));
    for (const file of files) {
      const content = fs.readFileSync(file, 'utf8');
      for (const prefix of forbiddenPrefixes) {
        assert.equal(
          content.includes(prefix),
          false,
          `Forbidden secret prefix ${prefix} found in ${file}`
        );
      }
    }
  });

  it('verifies manifest.yml uses synthetic placeholder Forge App ID and all 4 required actions', () => {
    const rootDir = path.resolve(__dirname, '..', '..');
    const manifest = fs.readFileSync(path.join(rootDir, 'manifest.yml'), 'utf8');
    assert.ok(manifest.includes('ari:cloud:ecosystem::app/00000000-0000-4000-8000-000000000000'));
    assert.ok(manifest.includes('audit-runbook-drift'));
    assert.ok(manifest.includes('simulate-remediation-playbook'));
    assert.ok(manifest.includes('verify-postmortem-sla'));
    assert.ok(manifest.includes('record-commander-attestation'));
  });
});
