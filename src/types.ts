export type IncidentSeverity = 'SEV-1' | 'SEV-2' | 'SEV-3';

export type ReadinessVerdict = 'RUNBOOK_VERIFIED' | 'REVIEW_REQUIRED' | 'INCIDENT_BLOCKED';

export type GateStatus = 'PASS' | 'WARN' | 'FAIL';

export type GateKey =
  | 'RUNBOOK_DRIFT'
  | 'POSTMORTEM_SLA'
  | 'GRAPH_ACTION_INTEGRITY'
  | 'ROLLBACK_SAFETY'
  | 'COMMANDER_QUORUM'
  | 'ATTESTATION_LEDGER';

export type TopologyStageId =
  | 'RESPONDER'
  | 'SERVICE'
  | 'RUNBOOK'
  | 'POSTMORTEM'
  | 'OWNERS'
  | 'COMMANDER';

export type McpToolName =
  | 'audit-runbook-drift'
  | 'simulate-remediation-playbook'
  | 'verify-postmortem-sla'
  | 'record-commander-attestation';

export interface ResponderIdentity {
  accountId: string;
  displayName: string;
  roleTitle: string;
  graphNodeId: string;
}

export interface RunbookStepCheck {
  stepNumber: number;
  title: string;
  command: string;
  drifted: boolean;
  driftReason: string;
  dryRunPassed: boolean;
  dryRunOutput: string;
  unsafeFlagsDetected: string[];
}

export interface ActionItemRecord {
  actionId: string;
  jiraKey: string;
  title: string;
  critical: boolean;
  ownerAccountId: string | null;
  ownerName: string | null;
  dueIso: string | null;
  serviceGraphNodeId: string | null;
  teamGraphNodeId: string | null;
  completed: boolean;
}

export interface ServiceDependencyEdge {
  fromServiceId: string;
  toServiceId: string;
  dependencyType: 'UPSTREAM' | 'DOWNSTREAM';
  graphNodeId: string;
  label: string;
}

export interface IncidentRecord {
  incidentId: string;
  jiraIssueKey: string;
  projectKey: string;
  title: string;
  summary: string;
  severity: IncidentSeverity;
  serviceId: string;
  serviceName: string;
  serviceGraphNodeId: string;
  teamGraphNodeId: string;
  runbook: {
    pageId: string;
    title: string;
    lastVerifiedIso: string;
    daysSinceVerified: number;
    commitsSinceRunbookUpdate: number;
    latestDeploymentSha: string;
    staleStepCount: number;
    steps: RunbookStepCheck[];
  };
  postmortem: {
    pageId: string;
    draftCreated: boolean;
    published: boolean;
    blamelessCheckPassed: boolean;
    slaTargetHours: number;
    hoursElapsed: number;
    timelineEventsLogged: number;
  };
  onCallResponder: ResponderIdentity;
  serviceOwner: ResponderIdentity;
  incidentCommander: ResponderIdentity;
  responderAttemptedSoloClose: boolean;
  commanderAttested: boolean;
  serviceOwnerAttested: boolean;
  actionItems: ActionItemRecord[];
  dependencies: ServiceDependencyEdge[];
}

export interface GateFinding {
  key: GateKey;
  label: string;
  status: GateStatus;
  score: number;
  maxScore: number;
  summary: string;
  citationIds: string[];
}

export interface IncidentEvaluation {
  incidentId: string;
  jiraIssueKey: string;
  readinessScore: number;
  verdict: ReadinessVerdict;
  driftIndexPct: number;
  postmortemHoursRemaining: number;
  postmortemSlaBreached: boolean;
  actionItemCoveragePct: number;
  orphanedActionCount: number;
  rollbackDryRunPassed: boolean;
  unsafeRollbackFlags: string[];
  responderSoloCloseBlocked: boolean;
  blockingReasons: string[];
  gates: GateFinding[];
}

export interface WhatIfPlaybookInput {
  patchStaleStepsCount?: number;
  markRunbookVerifiedToday?: boolean;
  publishPostmortemNow?: boolean;
  slaClockDeltaHours?: number;
  assignMissingActionOwners?: boolean;
  sanitizeRollbackCommands?: boolean;
  assignIndependentCommander?: boolean;
}

export interface PlaybookSimulationResult {
  incidentId: string;
  before: IncidentEvaluation;
  after: IncidentEvaluation;
  scoreDelta: number;
  verdictChanged: boolean;
  appliedActions: string[];
  recommendations: string[];
}

export interface TopologyNode {
  id: TopologyStageId;
  label: string;
  ownerName: string;
  graphNodeId: string;
  status: GateStatus;
  detail: string;
  x: number;
  y: number;
}

export interface TopologyEdge {
  from: TopologyStageId;
  to: TopologyStageId;
  label: string;
  blocked: boolean;
}

export interface DependencyTopologyAnalysis {
  incidentId: string;
  nodes: TopologyNode[];
  edges: TopologyEdge[];
  quorumReady: boolean;
  responderSoloCloseBlocked: boolean;
  upstreamCount: number;
  downstreamCount: number;
  cycleFree: boolean;
}

export interface AttestationLedgerEntry {
  seq: number;
  timestampIso: string;
  incidentId: string;
  jiraIssueKey: string;
  verdict: ReadinessVerdict;
  attesterId: string;
  attesterName: string;
  attesterRole: string;
  rationale: string;
  readinessScore: number;
  prevHash: string;
  entryHash: string;
}

export interface LedgerVerificationResult {
  valid: boolean;
  entryCount: number;
  latestHash: string;
  brokenAtSeq: number | null;
  reason: string;
}

export interface McpToolExecutionResult {
  ok: boolean;
  tool: McpToolName;
  summary: string;
  error?: string;
  reasoningTrace: string[];
  citations: {
    jiraKeys: string[];
    confluenceIds: string[];
    teamworkGraphNodes: string[];
  };
  data: Record<string, unknown>;
}

export interface WorkspaceState {
  mode: 'forge-live' | 'standalone-demo';
  activeIncidentId: string;
  activeIssueKey: string | null;
  activeProjectKey: string | null;
  incidents: IncidentRecord[];
  evaluations: Record<string, IncidentEvaluation>;
  topologies: Record<string, DependencyTopologyAnalysis>;
  ledgers: Record<string, AttestationLedgerEntry[]>;
  ledgerVerifications: Record<string, LedgerVerificationResult>;
}
