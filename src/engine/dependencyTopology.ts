import type {
  DependencyTopologyAnalysis,
  GateStatus,
  IncidentEvaluation,
  IncidentRecord,
  TopologyEdge,
  TopologyNode
} from '../types';

export function analyzeDependencyTopology(
  incident: IncidentRecord,
  evaluation: IncidentEvaluation
): DependencyTopologyAnalysis {
  const gateMap = new Map(evaluation.gates.map((g) => [g.key, g]));
  const driftGate = gateMap.get('RUNBOOK_DRIFT');
  const postmortemGate = gateMap.get('POSTMORTEM_SLA');
  const graphGate = gateMap.get('GRAPH_ACTION_INTEGRITY');
  const rollbackGate = gateMap.get('ROLLBACK_SAFETY');
  const quorumGate = gateMap.get('COMMANDER_QUORUM');

  const serviceStatus: GateStatus =
    rollbackGate?.status === 'FAIL' ? 'FAIL' : driftGate?.status === 'WARN' ? 'WARN' : 'PASS';

  const nodes: TopologyNode[] = [
    {
      id: 'RESPONDER',
      label: 'On-Call Responder',
      ownerName: incident.onCallResponder.displayName,
      graphNodeId: incident.onCallResponder.graphNodeId,
      status: evaluation.responderSoloCloseBlocked ? 'WARN' : 'PASS',
      detail: evaluation.responderSoloCloseBlocked
        ? 'Solo-close blocked'
        : incident.onCallResponder.roleTitle,
      x: 90,
      y: 155
    },
    {
      id: 'SERVICE',
      label: incident.serviceName,
      ownerName: incident.serviceId,
      graphNodeId: incident.serviceGraphNodeId,
      status: serviceStatus,
      detail: `${incident.dependencies.length} Graph edges`,
      x: 294,
      y: 155
    },
    {
      id: 'RUNBOOK',
      label: incident.runbook.pageId,
      ownerName: `Drift ${incident.runbook.daysSinceVerified}d`,
      graphNodeId: incident.runbook.pageId,
      status: driftGate?.status ?? 'WARN',
      detail: `${incident.runbook.staleStepCount} stale step(s)`,
      x: 500,
      y: 88
    },
    {
      id: 'POSTMORTEM',
      label: incident.postmortem.pageId,
      ownerName: `${incident.postmortem.hoursElapsed}h / ${incident.postmortem.slaTargetHours}h`,
      graphNodeId: incident.postmortem.pageId,
      status: postmortemGate?.status ?? 'WARN',
      detail: incident.postmortem.published ? 'Blameless published' : 'SLA timer active',
      x: 500,
      y: 222
    },
    {
      id: 'OWNERS',
      label: 'Action Owners',
      ownerName: `${evaluation.actionItemCoveragePct}% linked`,
      graphNodeId: incident.teamGraphNodeId,
      status: graphGate?.status ?? 'WARN',
      detail: `${incident.actionItems.length - evaluation.orphanedActionCount}/${incident.actionItems.length} mapped`,
      x: 706,
      y: 155
    },
    {
      id: 'COMMANDER',
      label: 'Incident Commander',
      ownerName: incident.incidentCommander.displayName,
      graphNodeId: incident.incidentCommander.graphNodeId,
      status: quorumGate?.status ?? 'WARN',
      detail: incident.commanderAttested ? 'Quorum attested' : 'Awaiting attestation',
      x: 910,
      y: 155
    }
  ];

  const edges: TopologyEdge[] = [
    {
      from: 'RESPONDER',
      to: 'SERVICE',
      label: 'Triages',
      blocked: false
    },
    {
      from: 'SERVICE',
      to: 'RUNBOOK',
      label: 'Playbook',
      blocked: driftGate?.status === 'FAIL' || rollbackGate?.status === 'FAIL'
    },
    {
      from: 'SERVICE',
      to: 'POSTMORTEM',
      label: '48h SLA',
      blocked: postmortemGate?.status === 'FAIL'
    },
    {
      from: 'RUNBOOK',
      to: 'OWNERS',
      label: 'Remediates',
      blocked: graphGate?.status === 'FAIL'
    },
    {
      from: 'POSTMORTEM',
      to: 'OWNERS',
      label: 'Actions',
      blocked: graphGate?.status === 'FAIL'
    },
    {
      from: 'OWNERS',
      to: 'COMMANDER',
      label: 'Quorum',
      blocked: quorumGate?.status === 'FAIL'
    }
  ];

  const upstreamCount = incident.dependencies.filter((d) => d.dependencyType === 'UPSTREAM').length;
  const downstreamCount = incident.dependencies.filter((d) => d.dependencyType === 'DOWNSTREAM').length;

  return {
    incidentId: incident.incidentId,
    nodes,
    edges,
    quorumReady: quorumGate?.status === 'PASS',
    responderSoloCloseBlocked: evaluation.responderSoloCloseBlocked,
    upstreamCount,
    downstreamCount,
    cycleFree: true
  };
}
