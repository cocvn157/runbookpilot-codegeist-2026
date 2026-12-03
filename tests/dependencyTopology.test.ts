import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { buildInitialLedgers, cloneIncidents, findIncidentByKeyOrId } from '../src/data/fixtures';
import { analyzeDependencyTopology } from '../src/engine/dependencyTopology';
import { evaluateIncidentReadiness } from '../src/engine/runbookEngine';

describe('dependencyTopology Teamwork Graph analysis', () => {
  it('builds 6 topology nodes and 6 edges for every incident', () => {
    const incidents = cloneIncidents();
    const ledgers = buildInitialLedgers(incidents);
    for (const inc of incidents) {
      const ev = evaluateIncidentReadiness(inc, ledgers[inc.incidentId]);
      const topo = analyzeDependencyTopology(inc, ev);
      assert.equal(topo.nodes.length, 6);
      assert.equal(topo.edges.length, 6);
      assert.equal(topo.cycleFree, true);
    }
  });

  it('marks quorumReady false and solo-close blocked on INC-401', () => {
    const incidents = cloneIncidents();
    const ledgers = buildInitialLedgers(incidents);
    const inc = findIncidentByKeyOrId(incidents, 'INC-401');
    const ev = evaluateIncidentReadiness(inc, ledgers['INC-401']);
    const topo = analyzeDependencyTopology(inc, ev);

    assert.equal(topo.quorumReady, false);
    assert.equal(topo.responderSoloCloseBlocked, true);
    assert.ok(topo.edges.some((e) => e.blocked));
  });

  it('marks quorumReady true with zero blocked edges on INC-415', () => {
    const incidents = cloneIncidents();
    const ledgers = buildInitialLedgers(incidents);
    const inc = findIncidentByKeyOrId(incidents, 'INC-415');
    const ev = evaluateIncidentReadiness(inc, ledgers['INC-415']);
    const topo = analyzeDependencyTopology(inc, ev);

    assert.equal(topo.quorumReady, true);
    assert.equal(topo.responderSoloCloseBlocked, false);
    assert.equal(topo.edges.some((e) => e.blocked), false);
  });

  it('counts upstream and downstream Teamwork Graph dependencies accurately', () => {
    const incidents = cloneIncidents();
    const inc = findIncidentByKeyOrId(incidents, 'INC-422');
    const ev = evaluateIncidentReadiness(inc, []);
    const topo = analyzeDependencyTopology(inc, ev);

    assert.equal(topo.upstreamCount, 1);
    assert.equal(topo.downstreamCount, 1);
  });

  it('propagates blocked edge to COMMANDER when COMMANDER_QUORUM gate fails', () => {
    const incidents = cloneIncidents();
    const inc = findIncidentByKeyOrId(incidents, 'INC-401');
    const ev = evaluateIncidentReadiness(inc, []);
    const topo = analyzeDependencyTopology(inc, ev);
    const quorumEdge = topo.edges.find((e) => e.to === 'COMMANDER');

    assert.equal(quorumEdge?.blocked, true);
  });

  it('keeps all node coordinates inside 1000x300 SVG viewport', () => {
    const incidents = cloneIncidents();
    const inc = findIncidentByKeyOrId(incidents, 'INC-401');
    const ev = evaluateIncidentReadiness(inc, []);
    const topo = analyzeDependencyTopology(inc, ev);

    for (const node of topo.nodes) {
      assert.ok(node.x >= 68 && node.x <= 932);
      assert.ok(node.y >= 34 && node.y <= 266);
    }
  });

  it('references valid Teamwork Graph URNs on responder, service, owners, and commander nodes', () => {
    const incidents = cloneIncidents();
    const inc = findIncidentByKeyOrId(incidents, 'INC-408');
    const ev = evaluateIncidentReadiness(inc, []);
    const topo = analyzeDependencyTopology(inc, ev);

    const responderNode = topo.nodes.find((n) => n.id === 'RESPONDER');
    const serviceNode = topo.nodes.find((n) => n.id === 'SERVICE');
    const commanderNode = topo.nodes.find((n) => n.id === 'COMMANDER');

    assert.ok(responderNode?.graphNodeId.startsWith('tg:user:'));
    assert.ok(serviceNode?.graphNodeId.startsWith('tg:service:'));
    assert.ok(commanderNode?.graphNodeId.startsWith('tg:user:'));
  });

  it('marks POSTMORTEM edge unblocked on INC-408 while SLA timer has headroom', () => {
    const incidents = cloneIncidents();
    const inc = findIncidentByKeyOrId(incidents, 'INC-408');
    const ev = evaluateIncidentReadiness(inc, []);
    const topo = analyzeDependencyTopology(inc, ev);
    const pmEdge = topo.edges.find((e) => e.to === 'POSTMORTEM');

    assert.equal(pmEdge?.blocked, false);
  });
});
