import '@fontsource/ibm-plex-sans/400.css';
import '@fontsource/ibm-plex-sans/500.css';
import '@fontsource/ibm-plex-sans/600.css';
import '@fontsource/ibm-plex-mono/400.css';
import '@fontsource/ibm-plex-mono/500.css';
import '@fontsource/ibm-plex-mono/600.css';

import {
  tamperLedgerForDrill,
  verifyLedgerChain
} from '../../src/engine/attestationLedger';
import { simulateRemediationPlaybook } from '../../src/engine/playbookSimulator';
import type {
  AttestationLedgerEntry,
  DependencyTopologyAnalysis,
  GateStatus,
  IncidentEvaluation,
  IncidentRecord,
  McpToolExecutionResult,
  McpToolName,
  PlaybookSimulationResult,
  ReadinessVerdict,
  WhatIfPlaybookInput,
  WorkspaceState
} from '../../src/types';
import {
  executeMcpToolCall,
  fetchWorkspaceState,
  generateIncidentBrief,
  runPlaybookSimulation,
  submitCommanderAttestation
} from './bridgeClient';

type TabKey = 'gates' | 'quorum' | 'radar';

interface AppState {
  workspace: WorkspaceState | null;
  activeTab: TabKey;
  selectedIncidentId: string;
  simInput: WhatIfPlaybookInput;
  simResult: PlaybookSimulationResult | null;
  slaFilter: 'ALL' | ReadinessVerdict;
  mcpTool: McpToolName;
  mcpResult: McpToolExecutionResult | null;
  attesterId: string;
  attestVerdict: ReadinessVerdict;
  attestRationale: string;
  attestPostJira: boolean;
  attestFeedback: { ok: boolean; text: string } | null;
  tamperDrillActive: boolean;
  tamperedLedger: AttestationLedgerEntry[] | null;
  exportedFormat: 'markdown' | 'adf' | null;
  exportedText: string;
}

const state: AppState = {
  workspace: null,
  activeTab: 'gates',
  selectedIncidentId: 'INC-401',
  simInput: {},
  simResult: null,
  slaFilter: 'ALL',
  mcpTool: 'audit-runbook-drift',
  mcpResult: null,
  attesterId: 'usr-ic-hana',
  attestVerdict: 'RUNBOOK_VERIFIED',
  attestRationale:
    'Verified runbook steps against cluster dry-run, 48h blameless postmortem published, and Teamwork Graph action owners linked.',
  attestPostJira: false,
  attestFeedback: null,
  tamperDrillActive: false,
  tamperedLedger: null,
  exportedFormat: null,
  exportedText: ''
};

function escapeHtml(text: string): string {
  return text
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function svgIcon(name: 'shield' | 'check' | 'alert' | 'x' | 'git' | 'clock' | 'terminal' | 'users' | 'file' | 'activity'): string {
  const paths: Record<typeof name, string> = {
    shield: '<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10Z"/>',
    check: '<path d="M20 6 9 17l-5-5"/>',
    alert: '<path d="M12 9v4"/><path d="M12 17h.01"/><path d="M10.29 3.86 1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0Z"/>',
    x: '<circle cx="12" cy="12" r="9"/><path d="m15 9-6 6"/><path d="m9 9 6 6"/>',
    git: '<circle cx="6" cy="6" r="3"/><circle cx="18" cy="18" r="3"/><path d="M6 9v6a3 3 0 0 0 3 3h6"/>',
    clock: '<circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/>',
    terminal: '<path d="m4 17 6-6-6-6"/><path d="M12 19h8"/>',
    users: '<path d="M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2"/><circle cx="9" cy="7" r="4"/><path d="M22 21v-2a4 4 0 0 0-3-3.87"/><path d="M16 3.13a4 4 0 0 1 0 7.75"/>',
    file: '<path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8Z"/><path d="M14 2v6h6"/>',
    activity: '<path d="M22 12h-4l-3 9L9 3l-3 9H2"/>'
  };
  return `<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${paths[name]}</svg>`;
}

function statusClass(status: GateStatus): string {
  if (status === 'PASS') return 'badge-pass';
  if (status === 'WARN') return 'badge-warn';
  return 'badge-fail';
}

function verdictClass(verdict: ReadinessVerdict): string {
  if (verdict === 'RUNBOOK_VERIFIED') return 'badge-pass';
  if (verdict === 'REVIEW_REQUIRED') return 'badge-warn';
  return 'badge-fail';
}

function verdictLabel(verdict: ReadinessVerdict): string {
  if (verdict === 'RUNBOOK_VERIFIED') return 'Runbook verified';
  if (verdict === 'REVIEW_REQUIRED') return 'Review required';
  return 'Incident blocked';
}

function getActiveBundle(): {
  workspace: WorkspaceState;
  incident: IncidentRecord;
  evaluation: IncidentEvaluation;
  topology: DependencyTopologyAnalysis;
  ledger: AttestationLedgerEntry[];
} | null {
  if (!state.workspace) return null;
  const incident =
    state.workspace.incidents.find((i) => i.incidentId === state.selectedIncidentId) ??
    state.workspace.incidents[0];
  const evaluation = state.workspace.evaluations[incident.incidentId];
  const topology = state.workspace.topologies[incident.incidentId];
  const ledger = state.workspace.ledgers[incident.incidentId] ?? [];
  return { workspace: state.workspace, incident, evaluation, topology, ledger };
}

function renderTopologySvg(topology: DependencyTopologyAnalysis, incident: IncidentRecord): string {
  const nodeFill = (status: GateStatus) =>
    status === 'PASS' ? '#ECFDF5' : status === 'WARN' ? '#FFFBEB' : '#FEF2F2';
  const nodeStroke = (status: GateStatus) =>
    status === 'PASS' ? '#15803D' : status === 'WARN' ? '#B45309' : '#B91C1C';
  const nodeText = (status: GateStatus) =>
    status === 'PASS' ? '#166534' : status === 'WARN' ? '#92400E' : '#991B1B';

  const nodeMap = new Map(topology.nodes.map((n) => [n.id, n]));

  const edgeSvg = topology.edges
    .map((edge) => {
      const from = nodeMap.get(edge.from);
      const to = nodeMap.get(edge.to);
      if (!from || !to) return '';
      const x1 = from.x + 68;
      const y1 = from.y;
      const x2 = to.x - 68;
      const y2 = to.y;
      const midX = (x1 + x2) / 2;
      const midY = (y1 + y2) / 2 - 8;
      const stroke = edge.blocked ? '#B91C1C' : '#94A3B8';
      const dash = edge.blocked ? 'stroke-dasharray="5 4"' : '';
      return `
        <path d="M ${x1} ${y1} C ${midX} ${y1}, ${midX} ${y2}, ${x2} ${y2}" fill="none" stroke="${stroke}" stroke-width="1.6" ${dash} marker-end="url(#arrow-${edge.blocked ? 'blocked' : 'ok'})" />
        <rect x="${midX - 30}" y="${midY - 9}" width="60" height="16" rx="4" fill="#FFFFFF" stroke="#E2E8F0" />
        <text x="${midX}" y="${midY + 2}" text-anchor="middle" font-size="10" font-family="IBM Plex Sans, sans-serif" fill="${edge.blocked ? '#B91C1C' : '#475569'}">${escapeHtml(edge.label)}</text>
      `;
    })
    .join('');

  const nodeSvg = topology.nodes
    .map((node) => {
      const fill = nodeFill(node.status);
      const stroke = nodeStroke(node.status);
      const textColor = nodeText(node.status);
      return `
        <g transform="translate(${node.x - 68}, ${node.y - 34})">
          <rect width="136" height="68" rx="8" fill="${fill}" stroke="${stroke}" stroke-width="1.4" />
          <text x="10" y="20" font-size="11" font-weight="600" font-family="IBM Plex Sans, sans-serif" fill="#0F172A">${escapeHtml(node.label.slice(0, 20))}</text>
          <text x="10" y="37" font-size="11" font-family="IBM Plex Sans, sans-serif" fill="${textColor}">${escapeHtml(node.ownerName.slice(0, 21))}</text>
          <text x="10" y="54" font-size="10" font-family="IBM Plex Mono, monospace" fill="#64748B">${escapeHtml(node.detail.slice(0, 22))}</text>
        </g>
      `;
    })
    .join('');

  return `
    <svg class="topology-svg" viewBox="0 0 1000 300" role="img" aria-label="Teamwork Graph dependency and quorum topology for ${escapeHtml(incident.jiraIssueKey)}">
      <defs>
        <marker id="arrow-ok" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
          <path d="M 0 1 L 8 5 L 0 9 z" fill="#64748B" />
        </marker>
        <marker id="arrow-blocked" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
          <path d="M 0 1 L 8 5 L 0 9 z" fill="#B91C1C" />
        </marker>
      </defs>
      <rect x="0" y="0" width="1000" height="300" fill="#F8FAFC" rx="8" />
      ${edgeSvg}
      ${nodeSvg}
    </svg>
  `;
}

function renderGatesTab(
  incident: IncidentRecord,
  evaluation: IncidentEvaluation
): string {
  const sim =
    state.simResult && state.simResult.incidentId === incident.incidentId
      ? state.simResult
      : simulateRemediationPlaybook(incident, state.simInput, state.workspace?.ledgers[incident.incidentId] ?? []);

  const gateRows = evaluation.gates
    .map((gate) => {
      const iconName =
        gate.status === 'PASS' ? 'check' : gate.status === 'WARN' ? 'alert' : 'x';
      const citations = gate.citationIds
        .map((id) => `<span class="tag mono">${escapeHtml(id)}</span>`)
        .join('');
      return `
        <div class="gate-row">
          <div class="gate-icon-box">${svgIcon(iconName)}</div>
          <div>
            <div class="gate-row-title">
              <span>${escapeHtml(gate.label)}</span>
              <span class="verdict-badge ${statusClass(gate.status)}">${gate.status}</span>
            </div>
            <p class="gate-row-summary">${escapeHtml(gate.summary)}</p>
            <div class="gate-citations">${citations}</div>
          </div>
          <div class="gate-score-col">
            <span class="gate-score tabular">${gate.score}/${gate.maxScore}</span>
          </div>
        </div>
      `;
    })
    .join('');

  const stepCards = incident.runbook.steps
    .map((step) => {
      const badgeCls = step.dryRunPassed && !step.drifted ? 'badge-pass' : step.dryRunPassed ? 'badge-warn' : 'badge-fail';
      const badgeLabel = step.dryRunPassed && !step.drifted ? 'Verified' : step.dryRunPassed ? 'Drifted' : 'Blocked';
      return `
        <div class="step-card">
          <div class="step-head">
            <span class="step-title">Step ${step.stepNumber}: ${escapeHtml(step.title)}</span>
            <span class="verdict-badge ${badgeCls}">${badgeLabel}</span>
          </div>
          <pre class="cmd-box">${escapeHtml(step.command)}</pre>
          <div class="step-output">${escapeHtml(step.dryRunOutput)}${step.driftReason ? ` — ${escapeHtml(step.driftReason)}` : ''}</div>
        </div>
      `;
    })
    .join('');

  const maxPatchSteps = Math.max(0, incident.runbook.staleStepCount);
  const currentPatchVal = Math.min(maxPatchSteps, state.simInput.patchStaleStepsCount ?? 0);
  const currentSlaDelta = state.simInput.slaClockDeltaHours ?? 0;

  return `
    <div class="workspace-grid">
      <div class="stack-col">
        <section class="panel">
          <div class="panel-header">
            <div>
              <h2 class="panel-title">6-Gate Incident &amp; Runbook Readiness</h2>
              <p class="panel-desc">${escapeHtml(incident.title)} · ${escapeHtml(incident.summary)}</p>
            </div>
            <span class="verdict-badge ${verdictClass(evaluation.verdict)}">${verdictLabel(evaluation.verdict)}</span>
          </div>
          <div class="gate-list">${gateRows}</div>
        </section>

        <section class="panel">
          <div class="panel-header">
            <div>
              <h2 class="panel-title">Runbook Step &amp; Rollback Safety Dry-Run</h2>
              <p class="panel-desc">Confluence ${escapeHtml(incident.runbook.pageId)} vs commit ${escapeHtml(incident.runbook.latestDeploymentSha)}</p>
            </div>
            <span class="tag mono">${incident.runbook.steps.length} steps</span>
          </div>
          <div class="step-list">${stepCards}</div>
        </section>
      </div>

      <div class="stack-col">
        <section class="panel">
          <div class="panel-header">
            <div>
              <h2 class="panel-title">What-If Playbook Simulator</h2>
              <p class="panel-desc">Non-destructive remediation forecast without mutating Forge storage</p>
            </div>
            <button type="button" class="btn" id="btn-reset-sim">Reset</button>
          </div>

          <div class="sim-score-banner">
            <div>
              <div class="kpi-label">Simulated readiness</div>
              <div class="sim-delta-main tabular">
                <span class="sim-num">${sim.before.readinessScore}</span>
                <span class="sim-arrow">to</span>
                <span class="sim-num">${sim.after.readinessScore}/100</span>
                <span class="sim-delta-chip">${sim.scoreDelta >= 0 ? `+${sim.scoreDelta}` : sim.scoreDelta} pts</span>
              </div>
            </div>
            <span class="verdict-badge ${verdictClass(sim.after.verdict)}">${verdictLabel(sim.after.verdict)}</span>
          </div>

          <div class="control-group">
            <div class="slider-row">
              <div class="slider-head">
                <span>Patch stale runbook steps</span>
                <span class="mono tabular">${currentPatchVal} / ${maxPatchSteps}</span>
              </div>
              <input class="slider-input" id="sim-patch-steps" type="range" min="0" max="${maxPatchSteps}" step="1" value="${currentPatchVal}" ${maxPatchSteps === 0 ? 'disabled' : ''} />
            </div>

            <div class="slider-row">
              <div class="slider-head">
                <span>Postmortem SLA window shift</span>
                <span class="mono tabular">${currentSlaDelta >= 0 ? `+${currentSlaDelta}` : currentSlaDelta}h</span>
              </div>
              <input class="slider-input" id="sim-sla-delta" type="range" min="-12" max="24" step="2" value="${currentSlaDelta}" />
            </div>

            <label class="toggle-row">
              <span>Mark Confluence runbook verified today</span>
              <input type="checkbox" id="sim-verify-today" ${state.simInput.markRunbookVerifiedToday ? 'checked' : ''} />
            </label>

            <label class="toggle-row">
              <span>Publish blameless postmortem &amp; lock 48h SLA</span>
              <input type="checkbox" id="sim-publish-pm" ${state.simInput.publishPostmortemNow ? 'checked' : ''} />
            </label>

            <label class="toggle-row">
              <span>Assign orphaned action items to Service Owner</span>
              <input type="checkbox" id="sim-assign-owners" ${state.simInput.assignMissingActionOwners ? 'checked' : ''} />
            </label>

            <label class="toggle-row">
              <span>Sanitize unsafe rollback flags &amp; dry-run</span>
              <input type="checkbox" id="sim-sanitize-cmd" ${state.simInput.sanitizeRollbackCommands ? 'checked' : ''} />
            </label>

            <label class="toggle-row">
              <span>Assign independent Incident Commander quorum</span>
              <input type="checkbox" id="sim-assign-commander" ${state.simInput.assignIndependentCommander ? 'checked' : ''} />
            </label>
          </div>

          <div class="btn-row" style="margin-top: 12px;">
            <button type="button" class="btn btn-accent" id="btn-sim-pass-all">Preview full remediation</button>
          </div>

          ${
            sim.appliedActions.length > 0
              ? `<ul class="sim-actions-list">${sim.appliedActions.map((a) => `<li>${escapeHtml(a)}</li>`).join('')}</ul>`
              : `<p class="panel-desc" style="margin-top: 12px;">Adjust controls above to model readiness impact before executing Jira or Confluence edits.</p>`
          }
        </section>
      </div>
    </div>
  `;
}

function renderQuorumTab(
  incident: IncidentRecord,
  evaluation: IncidentEvaluation,
  topology: DependencyTopologyAnalysis,
  ledger: AttestationLedgerEntry[]
): string {
  const displayedLedger =
    state.tamperDrillActive && state.tamperedLedger ? state.tamperedLedger : ledger;
  const verification = verifyLedgerChain(displayedLedger);

  const actionRows = incident.actionItems
    .map((item) => {
      const linked = Boolean(item.ownerAccountId) && Boolean(item.serviceGraphNodeId);
      return `
        <tr>
          <td class="mono">${escapeHtml(item.jiraKey)}</td>
          <td>${escapeHtml(item.title)}</td>
          <td>${item.ownerName ? escapeHtml(item.ownerName) : '<span class="verdict-badge badge-fail">Unassigned</span>'}</td>
          <td class="mono">${item.serviceGraphNodeId ? escapeHtml(item.serviceGraphNodeId) : 'Missing link'}</td>
          <td><span class="verdict-badge ${linked ? 'badge-pass' : 'badge-fail'}">${linked ? 'Linked' : 'Orphaned'}</span></td>
        </tr>
      `;
    })
    .join('');

  const ledgerCards = displayedLedger
    .slice()
    .reverse()
    .map(
      (entry) => `
      <div class="ledger-item">
        <div class="ledger-top">
          <span class="mono">#${entry.seq} · ${escapeHtml(entry.attesterName)} (${escapeHtml(entry.attesterRole)})</span>
          <span class="verdict-badge ${verdictClass(entry.verdict)}">${verdictLabel(entry.verdict)}</span>
        </div>
        <p class="gate-row-summary">${escapeHtml(entry.rationale)}</p>
        <div class="ledger-hash mono">sha256: ${escapeHtml(entry.entryHash)} · prev: ${escapeHtml(entry.prevHash.slice(0, 16))}…</div>
      </div>
    `
    )
    .join('');

  return `
    <div class="stack-col" style="margin-top: 16px;">
      <section class="panel">
        <div class="panel-header">
          <div>
            <h2 class="panel-title">Teamwork Graph Dependency &amp; Non-Commander Quorum</h2>
            <p class="panel-desc">Upstream (${topology.upstreamCount}) &amp; downstream (${topology.downstreamCount}) service graph · Cycle-free DAG: ${topology.cycleFree ? 'Verified' : 'Cycle'}</p>
          </div>
          <span class="verdict-badge ${topology.responderSoloCloseBlocked ? 'badge-warn' : 'badge-pass'}">
            ${topology.responderSoloCloseBlocked ? 'On-call solo-close blocked' : 'Quorum satisfied'}
          </span>
        </div>
        <div class="svg-wrap">${renderTopologySvg(topology, incident)}</div>
        <div class="gate-citations" style="margin-top: 12px;">
          ${incident.dependencies
            .map(
              (dep) =>
                `<span class="tag mono">${escapeHtml(dep.dependencyType)}: ${escapeHtml(dep.graphNodeId)} (${escapeHtml(dep.label)})</span>`
            )
            .join('')}
        </div>
      </section>

      <div class="workspace-grid" style="margin-top: 0;">
        <section class="panel">
          <div class="panel-header">
            <div>
              <h2 class="panel-title">Action-Item Owner &amp; Graph Coverage</h2>
              <p class="panel-desc">Coverage: ${evaluation.actionItemCoveragePct}% · ${evaluation.orphanedActionCount} orphaned item(s)</p>
            </div>
          </div>
          <div class="table-wrap">
            <table class="data-table">
              <thead>
                <tr>
                  <th>Jira</th>
                  <th>Remediation action</th>
                  <th>Owner</th>
                  <th>Graph node</th>
                  <th>Status</th>
                </tr>
              </thead>
              <tbody>${actionRows}</tbody>
            </table>
          </div>
        </section>

        <section class="panel">
          <div class="panel-header">
            <div>
              <h2 class="panel-title">Record Commander Attestation</h2>
              <p class="panel-desc">Tests live separation-of-duties guard and appends FIPS 180-4 SHA-256 entry</p>
            </div>
          </div>

          <div class="form-grid">
            <div>
              <label class="field-label" for="attest-actor">Attesting identity</label>
              <select class="select-field" id="attest-actor" style="width: 100%;">
                <option value="${escapeHtml(incident.incidentCommander.accountId)}" ${state.attesterId === incident.incidentCommander.accountId ? 'selected' : ''}>
                  ${escapeHtml(incident.incidentCommander.displayName)} (Incident Commander)
                </option>
                <option value="${escapeHtml(incident.serviceOwner.accountId)}" ${state.attesterId === incident.serviceOwner.accountId ? 'selected' : ''}>
                  ${escapeHtml(incident.serviceOwner.displayName)} (Service Owner)
                </option>
                <option value="${escapeHtml(incident.onCallResponder.accountId)}" ${state.attesterId === incident.onCallResponder.accountId ? 'selected' : ''}>
                  ${escapeHtml(incident.onCallResponder.displayName)} (On-Call Responder — Solo Guard Test)
                </option>
              </select>
            </div>
            <div>
              <label class="field-label" for="attest-verdict">Target verdict</label>
              <select class="select-field" id="attest-verdict" style="width: 100%;">
                <option value="RUNBOOK_VERIFIED" ${state.attestVerdict === 'RUNBOOK_VERIFIED' ? 'selected' : ''}>RUNBOOK_VERIFIED</option>
                <option value="REVIEW_REQUIRED" ${state.attestVerdict === 'REVIEW_REQUIRED' ? 'selected' : ''}>REVIEW_REQUIRED</option>
                <option value="INCIDENT_BLOCKED" ${state.attestVerdict === 'INCIDENT_BLOCKED' ? 'selected' : ''}>INCIDENT_BLOCKED</option>
              </select>
            </div>
          </div>

          <div style="margin-top: 12px;">
            <label class="field-label" for="attest-rationale">Attestation rationale</label>
            <textarea class="textarea-field" id="attest-rationale">${escapeHtml(state.attestRationale)}</textarea>
          </div>

          <div class="btn-row" style="margin-top: 12px;">
            <button type="button" class="btn btn-primary" id="btn-submit-attestation">Record SHA-256 attestation</button>
            <button type="button" class="btn ${state.tamperDrillActive ? 'btn-danger-outline' : ''}" id="btn-tamper-drill">
              ${state.tamperDrillActive ? 'Restore valid chain' : 'Run tamper drill'}
            </button>
            <button type="button" class="btn" id="btn-export-md">Export Markdown</button>
            <button type="button" class="btn" id="btn-export-adf">Export Jira ADF</button>
          </div>

          ${
            state.attestFeedback
              ? `<div class="alert-box ${state.attestFeedback.ok ? 'alert-ok' : 'alert-fail'}">${escapeHtml(state.attestFeedback.text)}</div>`
              : ''
          }

          <div class="alert-box ${verification.valid ? 'alert-ok' : 'alert-fail'}" style="margin-top: 12px;">
            <strong>${verification.valid ? 'SHA-256 Chain Verified' : 'Tamper Detected'}</strong> — ${escapeHtml(verification.reason)}
          </div>

          <div class="ledger-list" style="margin-top: 12px;">${ledgerCards}</div>

          ${
            state.exportedText
              ? `<pre class="export-pre">${escapeHtml(state.exportedText)}</pre>`
              : ''
          }
        </section>
      </div>
    </div>
  `;
}

function renderRadarTab(workspace: WorkspaceState): string {
  const rows = workspace.incidents
    .filter((inc) => {
      if (state.slaFilter === 'ALL') return true;
      return workspace.evaluations[inc.incidentId]?.verdict === state.slaFilter;
    })
    .map((inc) => {
      const ev = workspace.evaluations[inc.incidentId];
      const selected = inc.incidentId === state.selectedIncidentId;
      return `
        <tr class="clickable-row ${selected ? 'selected-row' : ''}" data-select-incident="${escapeHtml(inc.incidentId)}">
          <td class="mono">${escapeHtml(inc.jiraIssueKey)}</td>
          <td>${escapeHtml(inc.severity)}</td>
          <td>${escapeHtml(inc.serviceName)}</td>
          <td class="mono">${escapeHtml(inc.runbook.pageId)} (${inc.runbook.daysSinceVerified}d)</td>
          <td class="tabular">${inc.postmortem.hoursElapsed}h / ${inc.postmortem.slaTargetHours}h</td>
          <td class="tabular">${ev.readinessScore}/100</td>
          <td><span class="verdict-badge ${verdictClass(ev.verdict)}">${verdictLabel(ev.verdict)}</span></td>
        </tr>
      `;
    })
    .join('');

  const mcp = state.mcpResult;

  return `
    <div class="workspace-grid">
      <section class="panel">
        <div class="panel-header">
          <div>
            <h2 class="panel-title">Postmortem 48h SLA &amp; Drift Radar</h2>
            <p class="panel-desc">Click any incident row to load its runbook, rollback dry-run, and quorum graph</p>
          </div>
          <select class="select-field" id="sla-filter-select" aria-label="Filter incidents by verdict">
            <option value="ALL" ${state.slaFilter === 'ALL' ? 'selected' : ''}>All verdicts</option>
            <option value="INCIDENT_BLOCKED" ${state.slaFilter === 'INCIDENT_BLOCKED' ? 'selected' : ''}>Incident blocked</option>
            <option value="REVIEW_REQUIRED" ${state.slaFilter === 'REVIEW_REQUIRED' ? 'selected' : ''}>Review required</option>
            <option value="RUNBOOK_VERIFIED" ${state.slaFilter === 'RUNBOOK_VERIFIED' ? 'selected' : ''}>Runbook verified</option>
          </select>
        </div>

        <div class="table-wrap">
          <table class="data-table">
            <thead>
              <tr>
                <th>Jira</th>
                <th>Severity</th>
                <th>Service</th>
                <th>Runbook drift</th>
                <th>Postmortem SLA</th>
                <th>Score</th>
                <th>Verdict</th>
              </tr>
            </thead>
            <tbody>${rows}</tbody>
          </table>
        </div>
      </section>

      <section class="panel">
        <div class="panel-header">
          <div>
            <h2 class="panel-title">Rovo Agent &amp; MCP Server Workbench</h2>
            <p class="panel-desc">Execute Forge manifest actions with grounded 5-step reasoning traces</p>
          </div>
        </div>

        <div class="btn-row" style="margin-bottom: 12px;">
          <button type="button" class="btn ${state.mcpTool === 'audit-runbook-drift' ? 'btn-primary' : ''}" data-mcp-run="audit-runbook-drift">audit-runbook-drift</button>
          <button type="button" class="btn ${state.mcpTool === 'simulate-remediation-playbook' ? 'btn-primary' : ''}" data-mcp-run="simulate-remediation-playbook">simulate-remediation-playbook</button>
          <button type="button" class="btn ${state.mcpTool === 'verify-postmortem-sla' ? 'btn-primary' : ''}" data-mcp-run="verify-postmortem-sla">verify-postmortem-sla</button>
          <button type="button" class="btn ${state.mcpTool === 'record-commander-attestation' ? 'btn-primary' : ''}" data-mcp-run="record-commander-attestation">record-commander-attestation</button>
        </div>

        ${
          mcp
            ? `
              <div class="alert-box ${mcp.ok ? 'alert-ok' : 'alert-fail'}">
                <strong>${escapeHtml(mcp.tool)}</strong> — ${escapeHtml(mcp.summary)}
              </div>
              <ol class="trace-list">
                ${mcp.reasoningTrace.map((line) => `<li>${escapeHtml(line)}</li>`).join('')}
              </ol>
              <div class="gate-citations" style="margin-top: 10px;">
                ${mcp.citations.jiraKeys.map((k) => `<span class="tag mono">${escapeHtml(k)}</span>`).join('')}
                ${mcp.citations.confluenceIds.map((c) => `<span class="tag mono">${escapeHtml(c)}</span>`).join('')}
              </div>
              <pre class="export-pre">${escapeHtml(JSON.stringify(mcp.data, null, 2))}</pre>
            `
            : `<p class="panel-desc">Select an MCP action button above to run against the active incident context.</p>`
        }
      </section>
    </div>
  `;
}

function render(): void {
  const root = document.getElementById('app');
  if (!root) return;

  const bundle = getActiveBundle();
  if (!bundle) {
    root.innerHTML = `<main class="app-shell"><div class="panel">Loading RunbookPilot Incident Command Desk…</div></main>`;
    return;
  }

  const { workspace, incident, evaluation, topology, ledger } = bundle;
  const isLive = workspace.mode === 'forge-live';
  const slaText = incident.postmortem.published
    ? 'Published'
    : evaluation.postmortemSlaBreached
      ? `Breached ${Math.abs(evaluation.postmortemHoursRemaining)}h`
      : `${evaluation.postmortemHoursRemaining}h left`;

  const optionsHtml = workspace.incidents
    .map(
      (inc) =>
        `<option value="${escapeHtml(inc.incidentId)}" ${inc.incidentId === incident.incidentId ? 'selected' : ''}>${escapeHtml(inc.jiraIssueKey)} · ${escapeHtml(inc.severity)} · ${escapeHtml(inc.serviceName)}</option>`
    )
    .join('');

  let tabContent = '';
  if (state.activeTab === 'gates') {
    tabContent = renderGatesTab(incident, evaluation);
  } else if (state.activeTab === 'quorum') {
    tabContent = renderQuorumTab(incident, evaluation, topology, ledger);
  } else {
    tabContent = renderRadarTab(workspace);
  }

  root.innerHTML = `
    <main class="app-shell">
      <header class="topbar">
        <div class="brand-group">
          <div class="brand-mark">${svgIcon('file')}</div>
          <div>
            <h1 class="brand-title">RunbookPilot Rovo</h1>
            <p class="brand-subtitle">On-Call Runbook Drift, Postmortem 48h SLA &amp; Rollback Verification Desk</p>
          </div>
        </div>
        <div class="header-controls">
          <select class="incident-select" id="incident-selector" aria-label="Select incident">
            ${optionsHtml}
          </select>
          <span class="runtime-pill">
            <span class="status-dot ${isLive ? 'dot-live' : 'dot-demo'}"></span>
            <span>${isLive ? 'Forge Jira Live' : 'Standalone Preview'}</span>
          </span>
        </div>
      </header>

      <div class="tab-bar">
        <nav class="tabs" aria-label="Workspace views">
          <button type="button" class="tab-btn ${state.activeTab === 'gates' ? 'active' : ''}" data-tab="gates">
            ${svgIcon('shield')}<span>Readiness &amp; Playbook Sim</span>
          </button>
          <button type="button" class="tab-btn ${state.activeTab === 'quorum' ? 'active' : ''}" data-tab="quorum">
            ${svgIcon('users')}<span>Teamwork Graph &amp; Quorum</span>
          </button>
          <button type="button" class="tab-btn ${state.activeTab === 'radar' ? 'active' : ''}" data-tab="radar">
            ${svgIcon('activity')}<span>SLA Radar &amp; Rovo MCP</span>
          </button>
        </nav>
        <div class="context-meta">
          <span class="tag mono">${escapeHtml(incident.jiraIssueKey)}</span>
          <span class="tag tag-amber mono">DRIFT +${incident.runbook.daysSinceVerified}d</span>
          <span class="tag mono">${escapeHtml(incident.postmortem.pageId)}</span>
          <span class="tag mono">${escapeHtml(incident.serviceGraphNodeId)}</span>
        </div>
      </div>

      <section class="kpi-strip" aria-label="Incident summary metrics">
        <article class="kpi-card">
          <p class="kpi-label">Incident readiness score</p>
          <div class="kpi-value-row">
            <span class="kpi-figure tabular">${evaluation.readinessScore}/100</span>
            <span class="verdict-badge ${verdictClass(evaluation.verdict)}">${verdictLabel(evaluation.verdict)}</span>
          </div>
          <p class="kpi-sub">${evaluation.blockingReasons.length} blocking gate(s) · ${escapeHtml(incident.severity)}</p>
        </article>
        <article class="kpi-card">
          <p class="kpi-label">Runbook drift age</p>
          <div class="kpi-value-row">
            <span class="kpi-figure tabular">${incident.runbook.daysSinceVerified}d</span>
          </div>
          <p class="kpi-sub">${incident.runbook.commitsSinceRunbookUpdate} commits behind ${escapeHtml(incident.runbook.latestDeploymentSha)}</p>
        </article>
        <article class="kpi-card">
          <p class="kpi-label">Postmortem 48h SLA</p>
          <div class="kpi-value-row">
            <span class="kpi-figure tabular">${incident.postmortem.hoursElapsed}h</span>
          </div>
          <p class="kpi-sub">${escapeHtml(slaText)} · ${incident.postmortem.timelineEventsLogged} timeline events</p>
        </article>
        <article class="kpi-card">
          <p class="kpi-label">Rollback safety dry-run</p>
          <div class="kpi-value-row">
            <span class="kpi-figure tabular">${evaluation.rollbackDryRunPassed ? 'Pass' : 'Blocked'}</span>
          </div>
          <p class="kpi-sub">${
            evaluation.unsafeRollbackFlags.length > 0
              ? `Flagged: ${escapeHtml(evaluation.unsafeRollbackFlags.join(', '))}`
              : `${incident.runbook.steps.length} step(s) checked`
          }</p>
        </article>
      </section>

      ${tabContent}
    </main>
  `;

  bindEvents(incident);
}

function bindEvents(incident: IncidentRecord): void {
  const selector = document.getElementById('incident-selector') as HTMLSelectElement | null;
  if (selector) {
    selector.addEventListener('change', async () => {
      state.selectedIncidentId = selector.value;
      state.simInput = {};
      state.simResult = null;
      state.attestFeedback = null;
      state.tamperDrillActive = false;
      state.tamperedLedger = null;
      state.exportedText = '';
      state.attesterId =
        state.workspace?.incidents.find((i) => i.incidentId === selector.value)?.incidentCommander
          .accountId ?? 'usr-ic-hana';
      render();
    });
  }

  document.querySelectorAll<HTMLButtonElement>('[data-tab]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const next = btn.dataset.tab as TabKey;
      state.activeTab = next;
      if (next === 'radar' && !state.mcpResult) {
        void runMcpToolFromUi('audit-runbook-drift');
      } else {
        render();
      }
    });
  });

  // Simulator controls
  const refreshSim = async () => {
    state.simResult = await runPlaybookSimulation(incident.incidentId, state.simInput);
    render();
  };

  const patchSlider = document.getElementById('sim-patch-steps') as HTMLInputElement | null;
  if (patchSlider) {
    patchSlider.addEventListener('input', () => {
      state.simInput.patchStaleStepsCount = Number(patchSlider.value);
      void refreshSim();
    });
  }

  const slaSlider = document.getElementById('sim-sla-delta') as HTMLInputElement | null;
  if (slaSlider) {
    slaSlider.addEventListener('input', () => {
      state.simInput.slaClockDeltaHours = Number(slaSlider.value);
      void refreshSim();
    });
  }

  const bindCheck = (id: string, key: keyof WhatIfPlaybookInput) => {
    const el = document.getElementById(id) as HTMLInputElement | null;
    if (el) {
      el.addEventListener('change', () => {
        (state.simInput as Record<string, unknown>)[key] = el.checked;
        void refreshSim();
      });
    }
  };
  bindCheck('sim-verify-today', 'markRunbookVerifiedToday');
  bindCheck('sim-publish-pm', 'publishPostmortemNow');
  bindCheck('sim-assign-owners', 'assignMissingActionOwners');
  bindCheck('sim-sanitize-cmd', 'sanitizeRollbackCommands');
  bindCheck('sim-assign-commander', 'assignIndependentCommander');

  document.getElementById('btn-reset-sim')?.addEventListener('click', () => {
    state.simInput = {};
    state.simResult = null;
    render();
  });

  document.getElementById('btn-sim-pass-all')?.addEventListener('click', () => {
    state.simInput = {
      markRunbookVerifiedToday: true,
      publishPostmortemNow: true,
      assignMissingActionOwners: true,
      sanitizeRollbackCommands: true,
      assignIndependentCommander: true
    };
    void refreshSim();
  });

  // Attestation & Quorum controls
  const actorSelect = document.getElementById('attest-actor') as HTMLSelectElement | null;
  actorSelect?.addEventListener('change', () => {
    state.attesterId = actorSelect.value;
  });

  const verdictSelect = document.getElementById('attest-verdict') as HTMLSelectElement | null;
  verdictSelect?.addEventListener('change', () => {
    state.attestVerdict = verdictSelect.value as ReadinessVerdict;
  });

  const rationaleInput = document.getElementById('attest-rationale') as HTMLTextAreaElement | null;
  rationaleInput?.addEventListener('input', () => {
    state.attestRationale = rationaleInput.value;
  });

  document.getElementById('btn-submit-attestation')?.addEventListener('click', async () => {
    const actors = [incident.incidentCommander, incident.serviceOwner, incident.onCallResponder];
    const actor = actors.find((a) => a.accountId === state.attesterId) ?? incident.incidentCommander;
    const res = await submitCommanderAttestation({
      incidentOrIssueKey: incident.incidentId,
      verdict: state.attestVerdict,
      attesterId: actor.accountId,
      attesterName: actor.displayName,
      attesterRole: actor.roleTitle,
      rationale: state.attestRationale,
      postJiraComment: state.attestPostJira
    });
    if (res.ok) {
      state.attestFeedback = {
        ok: true,
        text: `Recorded SHA-256 attestation #${res.ledger[res.ledger.length - 1]?.seq ?? 1} by ${actor.displayName}.`
      };
      state.workspace = await fetchWorkspaceState(incident.incidentId);
    } else {
      state.attestFeedback = {
        ok: false,
        text: res.error ?? 'Attestation blocked by governance policy.'
      };
    }
    render();
  });

  document.getElementById('btn-tamper-drill')?.addEventListener('click', () => {
    const ledger = state.workspace?.ledgers[incident.incidentId] ?? [];
    if (state.tamperDrillActive) {
      state.tamperDrillActive = false;
      state.tamperedLedger = null;
    } else {
      state.tamperDrillActive = true;
      state.tamperedLedger = tamperLedgerForDrill(ledger);
    }
    render();
  });

  document.getElementById('btn-export-md')?.addEventListener('click', async () => {
    const brief = await generateIncidentBrief(incident.incidentId);
    state.exportedFormat = 'markdown';
    state.exportedText = brief.markdown;
    render();
  });

  document.getElementById('btn-export-adf')?.addEventListener('click', async () => {
    const brief = await generateIncidentBrief(incident.incidentId);
    state.exportedFormat = 'adf';
    state.exportedText = JSON.stringify(brief.adf, null, 2);
    render();
  });

  // Radar & MCP controls
  const slaFilter = document.getElementById('sla-filter-select') as HTMLSelectElement | null;
  slaFilter?.addEventListener('change', () => {
    state.slaFilter = slaFilter.value as 'ALL' | ReadinessVerdict;
    render();
  });

  document.querySelectorAll<HTMLTableRowElement>('[data-select-incident]').forEach((row) => {
    row.addEventListener('click', () => {
      const id = row.dataset.selectIncident;
      if (id) {
        state.selectedIncidentId = id;
        state.activeTab = 'gates';
        state.simInput = {};
        state.simResult = null;
        render();
      }
    });
  });

  document.querySelectorAll<HTMLButtonElement>('[data-mcp-run]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const tool = btn.dataset.mcpRun as McpToolName;
      void runMcpToolFromUi(tool);
    });
  });
}

async function runMcpToolFromUi(tool: McpToolName): Promise<void> {
  state.mcpTool = tool;
  const incident =
    state.workspace?.incidents.find((i) => i.incidentId === state.selectedIncidentId) ??
    state.workspace?.incidents[0];
  const key = incident?.incidentId ?? 'INC-401';

  let args: Record<string, unknown> = { incidentOrIssueKey: key };
  if (tool === 'simulate-remediation-playbook') {
    args = {
      incidentOrIssueKey: key,
      markRunbookVerifiedToday: true,
      publishPostmortemNow: true,
      assignMissingActionOwners: true,
      sanitizeRollbackCommands: true,
      assignIndependentCommander: true
    };
  } else if (tool === 'verify-postmortem-sla') {
    args = { projectOrServiceKey: 'INC', maxRecords: 10 };
  } else if (tool === 'record-commander-attestation') {
    args = {
      incidentOrIssueKey: key,
      verdict: 'REVIEW_REQUIRED',
      attesterId: incident?.incidentCommander.accountId ?? 'usr-ic-hana',
      attesterName: incident?.incidentCommander.displayName ?? 'Hana Sato',
      attesterRole: 'Principal Incident Commander',
      rationale: 'Verified runbook remediation checkpoint via Rovo MCP Workbench.'
    };
  }

  state.mcpResult = await executeMcpToolCall(tool, args);
  if (tool === 'record-commander-attestation' && state.mcpResult.ok) {
    state.workspace = await fetchWorkspaceState(key);
  }
  render();
}

async function init(): Promise<void> {
  state.workspace = await fetchWorkspaceState();
  state.selectedIncidentId = state.workspace.activeIncidentId;
  const active = state.workspace.incidents.find(
    (i) => i.incidentId === state.selectedIncidentId
  );
  if (active) {
    state.attesterId = active.incidentCommander.accountId;
  }
  render();
}

void init();
