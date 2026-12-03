import { appendAttestationEntry, GENESIS_HASH } from '../engine/attestationLedger';
import { evaluateIncidentReadiness } from '../engine/runbookEngine';
import type { AttestationLedgerEntry, IncidentRecord } from '../types';

export const INCIDENT_FIXTURES: IncidentRecord[] = [
  {
    incidentId: 'INC-401',
    jiraIssueKey: 'INC-401',
    projectKey: 'INC',
    title: 'Checkout Edge 502 Spike — Payments Gateway',
    summary:
      'Elevated 502 upstream resets on payments-edge pods following Envoy route timeout refactor; runbook steps drifted 94 days behind cluster manifests.',
    severity: 'SEV-1',
    serviceId: 'svc-payments-edge',
    serviceName: 'Payments Edge Gateway',
    serviceGraphNodeId: 'tg:service:payments-edge',
    teamGraphNodeId: 'tg:team:checkout-sre',
    runbook: {
      pageId: 'CONF-RB-112',
      title: 'Payments Edge 502 Failover & Circuit Breaker Runbook',
      lastVerifiedIso: '2026-08-31T09:15:00.000Z',
      daysSinceVerified: 94,
      commitsSinceRunbookUpdate: 47,
      latestDeploymentSha: 'a94f3c1e',
      staleStepCount: 3,
      steps: [
        {
          stepNumber: 1,
          title: 'Drain Canary Route Weight',
          command: 'kubectl patch ingress payments-edge-v1beta1 --type=merge -p "{\\"weight\\":0}"',
          drifted: true,
          driftReason: 'References deprecated networking.k8s.io/v1beta1 ingress resource removed in cluster 1.30.',
          dryRunPassed: false,
          dryRunOutput: 'Error from server (NotFound): ingresses.extensions "payments-edge-v1beta1" not found',
          unsafeFlagsDetected: []
        },
        {
          stepNumber: 2,
          title: 'Rollback Payments Deployment',
          command: 'kubectl rollout undo deploy/payments-edge -n prod-us --force --all',
          drifted: true,
          driftReason: 'Contains unguarded --force --all flag on multi-tenant prod namespace.',
          dryRunPassed: false,
          dryRunOutput: 'Blocked by safety policy: destructive broad flag --force --all rejected in dry-run.',
          unsafeFlagsDetected: ['--force --all']
        },
        {
          stepNumber: 3,
          title: 'Reset Stale Edge Session Cache',
          command: 'redis-cli -h redis-edge-old.internal flushall',
          drifted: true,
          driftReason: 'Targets legacy decommissioned hostname and executes unguarded flushall.',
          dryRunPassed: false,
          dryRunOutput: 'Blocked by safety policy: unguarded flushall command prohibited on shared cache.',
          unsafeFlagsDetected: ['flushall']
        }
      ]
    },
    postmortem: {
      pageId: 'CONF-PM-401',
      draftCreated: true,
      published: false,
      blamelessCheckPassed: true,
      slaTargetHours: 48,
      hoursElapsed: 54,
      timelineEventsLogged: 14
    },
    onCallResponder: {
      accountId: 'usr-oncall-linh',
      displayName: 'Linh Pham',
      roleTitle: 'Primary On-Call SRE',
      graphNodeId: 'tg:user:linh-pham'
    },
    serviceOwner: {
      accountId: 'usr-owner-devon',
      displayName: 'Devon Ortiz',
      roleTitle: 'Payments Service Owner',
      graphNodeId: 'tg:user:devon-ortiz'
    },
    incidentCommander: {
      accountId: 'usr-ic-hana',
      displayName: 'Hana Sato',
      roleTitle: 'Principal Incident Commander',
      graphNodeId: 'tg:user:hana-sato'
    },
    responderAttemptedSoloClose: true,
    commanderAttested: false,
    serviceOwnerAttested: false,
    actionItems: [
      {
        actionId: 'AI-401-A',
        jiraKey: 'INC-402',
        title: 'Migrate payments-edge failover runbook to Gateway API HTTPRoute',
        critical: true,
        ownerAccountId: 'usr-owner-devon',
        ownerName: 'Devon Ortiz',
        dueIso: '2026-12-06T18:00:00.000Z',
        serviceGraphNodeId: 'tg:service:payments-edge',
        teamGraphNodeId: 'tg:team:checkout-sre',
        completed: false
      },
      {
        actionId: 'AI-401-B',
        jiraKey: 'INC-403',
        title: 'Replace global cache flush with keyspace prefix TTL invalidation',
        critical: true,
        ownerAccountId: null,
        ownerName: null,
        dueIso: null,
        serviceGraphNodeId: null,
        teamGraphNodeId: null,
        completed: false
      },
      {
        actionId: 'AI-401-C',
        jiraKey: 'INC-404',
        title: 'Add Envoy circuit-breaker saturation alert at 75% pool usage',
        critical: false,
        ownerAccountId: 'usr-oncall-linh',
        ownerName: 'Linh Pham',
        dueIso: '2026-12-09T18:00:00.000Z',
        serviceGraphNodeId: 'tg:service:payments-edge',
        teamGraphNodeId: 'tg:team:checkout-sre',
        completed: true
      }
    ],
    dependencies: [
      {
        fromServiceId: 'svc-api-ingress',
        toServiceId: 'svc-payments-edge',
        dependencyType: 'UPSTREAM',
        graphNodeId: 'tg:service:api-ingress',
        label: 'Edge TLS & Rate Limiter'
      },
      {
        fromServiceId: 'svc-payments-edge',
        toServiceId: 'svc-ledger-core',
        dependencyType: 'DOWNSTREAM',
        graphNodeId: 'tg:service:ledger-core',
        label: 'Settlement Ledger RPC'
      }
    ]
  },
  {
    incidentId: 'INC-408',
    jiraIssueKey: 'INC-408',
    projectKey: 'INC',
    title: 'Auth Token Cache Stampede — Identity Core',
    summary:
      'JWKS key rotation caused synchronous token re-signing across 18 identity pods; runbook has one minor TTL config drift.',
    severity: 'SEV-2',
    serviceId: 'svc-identity-core',
    serviceName: 'Identity Core Auth',
    serviceGraphNodeId: 'tg:service:identity-core',
    teamGraphNodeId: 'tg:team:identity-platform',
    runbook: {
      pageId: 'CONF-RB-204',
      title: 'Identity Token Cache Warmup & Circuit Bypass Runbook',
      lastVerifiedIso: '2026-10-26T14:20:00.000Z',
      daysSinceVerified: 38,
      commitsSinceRunbookUpdate: 14,
      latestDeploymentSha: '7c22d8b4',
      staleStepCount: 1,
      steps: [
        {
          stepNumber: 1,
          title: 'Enable Stale-While-Revalidate Cache Flag',
          command: 'kubectl set env deploy/identity-core TOKEN_SWR_TTL=120s -n prod-auth --dry-run=client',
          drifted: true,
          driftReason: 'Production Helm values updated default TTL window from 300s to 120s.',
          dryRunPassed: true,
          dryRunOutput: 'deployment.apps/identity-core env updated (dry run)',
          unsafeFlagsDetected: []
        },
        {
          stepNumber: 2,
          title: 'Rollback Identity Helm Revision',
          command: 'helm rollback identity-core 118 --namespace prod-auth --dry-run',
          drifted: false,
          driftReason: '',
          dryRunPassed: true,
          dryRunOutput: 'Rollback to revision 118 validated cleanly (dry run).',
          unsafeFlagsDetected: []
        }
      ]
    },
    postmortem: {
      pageId: 'CONF-PM-408',
      draftCreated: true,
      published: false,
      blamelessCheckPassed: true,
      slaTargetHours: 48,
      hoursElapsed: 31,
      timelineEventsLogged: 11
    },
    onCallResponder: {
      accountId: 'usr-oncall-tariq',
      displayName: 'Tariq Hassan',
      roleTitle: 'Platform On-Call SRE',
      graphNodeId: 'tg:user:tariq-hassan'
    },
    serviceOwner: {
      accountId: 'usr-owner-maya',
      displayName: 'Maya Chen',
      roleTitle: 'Identity Service Owner',
      graphNodeId: 'tg:user:maya-chen'
    },
    incidentCommander: {
      accountId: 'usr-ic-hana',
      displayName: 'Hana Sato',
      roleTitle: 'Principal Incident Commander',
      graphNodeId: 'tg:user:hana-sato'
    },
    responderAttemptedSoloClose: false,
    commanderAttested: false,
    serviceOwnerAttested: true,
    actionItems: [
      {
        actionId: 'AI-408-A',
        jiraKey: 'INC-409',
        title: 'Add singleflight coalescing around JWKS key refresh',
        critical: true,
        ownerAccountId: 'usr-owner-maya',
        ownerName: 'Maya Chen',
        dueIso: '2026-12-08T17:00:00.000Z',
        serviceGraphNodeId: 'tg:service:identity-core',
        teamGraphNodeId: 'tg:team:identity-platform',
        completed: true
      },
      {
        actionId: 'AI-408-B',
        jiraKey: 'INC-410',
        title: 'Sync CONF-RB-204 TTL reference from 300s to 120s',
        critical: false,
        ownerAccountId: 'usr-oncall-tariq',
        ownerName: 'Tariq Hassan',
        dueIso: '2026-12-07T17:00:00.000Z',
        serviceGraphNodeId: 'tg:service:identity-core',
        teamGraphNodeId: 'tg:team:identity-platform',
        completed: false
      }
    ],
    dependencies: [
      {
        fromServiceId: 'svc-api-ingress',
        toServiceId: 'svc-identity-core',
        dependencyType: 'UPSTREAM',
        graphNodeId: 'tg:service:api-ingress',
        label: 'OAuth Token Introspection'
      },
      {
        fromServiceId: 'svc-identity-core',
        toServiceId: 'svc-session-redis',
        dependencyType: 'DOWNSTREAM',
        graphNodeId: 'tg:service:session-redis',
        label: 'Session Keystore Cluster'
      }
    ]
  },
  {
    incidentId: 'INC-415',
    jiraIssueKey: 'INC-415',
    projectKey: 'INC',
    title: 'Search Indexer Replication Lag — Catalog Query',
    summary:
      'OpenSearch warm node rebalance delayed replica sync by 180s; runbook verified 9 days ago and postmortem published within 19 hours.',
    severity: 'SEV-2',
    serviceId: 'svc-catalog-search',
    serviceName: 'Catalog Search Cluster',
    serviceGraphNodeId: 'tg:service:catalog-search',
    teamGraphNodeId: 'tg:team:search-infra',
    runbook: {
      pageId: 'CONF-RB-309',
      title: 'OpenSearch Shard Rebalance & Read-Replica Drain Runbook',
      lastVerifiedIso: '2026-11-24T11:00:00.000Z',
      daysSinceVerified: 9,
      commitsSinceRunbookUpdate: 3,
      latestDeploymentSha: 'f03a91c7',
      staleStepCount: 0,
      steps: [
        {
          stepNumber: 1,
          title: 'Throttle Shard Recovery Bandwidth',
          command: 'curl -s -X PUT "$SEARCH_ENDPOINT/_cluster/settings" -d "{\\"transient\\":{\\"indices.recovery.max_bytes_per_sec\\":\\"120mb\\"}}"',
          drifted: false,
          driftReason: '',
          dryRunPassed: true,
          dryRunOutput: 'Cluster transient setting acknowledged (dry run verified).',
          unsafeFlagsDetected: []
        },
        {
          stepNumber: 2,
          title: 'Roll Back Catalog Indexer Rollout',
          command: 'kubectl argo rollouts undo catalog-indexer -n prod-search --dry-run=client',
          drifted: false,
          driftReason: '',
          dryRunPassed: true,
          dryRunOutput: 'rollout.argoproj.io/catalog-indexer dry-run passed.',
          unsafeFlagsDetected: []
        }
      ]
    },
    postmortem: {
      pageId: 'CONF-PM-415',
      draftCreated: true,
      published: true,
      blamelessCheckPassed: true,
      slaTargetHours: 48,
      hoursElapsed: 19,
      timelineEventsLogged: 16
    },
    onCallResponder: {
      accountId: 'usr-sre-omar',
      displayName: 'Omar Haddad',
      roleTitle: 'Search On-Call SRE',
      graphNodeId: 'tg:user:omar-haddad'
    },
    serviceOwner: {
      accountId: 'usr-owner-keiko',
      displayName: 'Keiko Tanaka',
      roleTitle: 'Search Infra Owner',
      graphNodeId: 'tg:user:keiko-tanaka'
    },
    incidentCommander: {
      accountId: 'usr-ic-hana',
      displayName: 'Hana Sato',
      roleTitle: 'Principal Incident Commander',
      graphNodeId: 'tg:user:hana-sato'
    },
    responderAttemptedSoloClose: false,
    commanderAttested: true,
    serviceOwnerAttested: true,
    actionItems: [
      {
        actionId: 'AI-415-A',
        jiraKey: 'INC-416',
        title: 'Pin shard rebalance concurrency to 2 per availability zone',
        critical: true,
        ownerAccountId: 'usr-owner-keiko',
        ownerName: 'Keiko Tanaka',
        dueIso: '2026-12-05T17:00:00.000Z',
        serviceGraphNodeId: 'tg:service:catalog-search',
        teamGraphNodeId: 'tg:team:search-infra',
        completed: true
      },
      {
        actionId: 'AI-415-B',
        jiraKey: 'INC-417',
        title: 'Add replica lag synthetic probe to CONF-RB-309 pre-check',
        critical: false,
        ownerAccountId: 'usr-sre-omar',
        ownerName: 'Omar Haddad',
        dueIso: '2026-12-06T17:00:00.000Z',
        serviceGraphNodeId: 'tg:service:catalog-search',
        teamGraphNodeId: 'tg:team:search-infra',
        completed: true
      }
    ],
    dependencies: [
      {
        fromServiceId: 'svc-storefront-bff',
        toServiceId: 'svc-catalog-search',
        dependencyType: 'UPSTREAM',
        graphNodeId: 'tg:service:storefront-bff',
        label: 'Catalog Query GraphQL'
      },
      {
        fromServiceId: 'svc-catalog-search',
        toServiceId: 'svc-product-cdc',
        dependencyType: 'DOWNSTREAM',
        graphNodeId: 'tg:service:product-cdc',
        label: 'Product CDC Stream'
      }
    ]
  },
  {
    incidentId: 'INC-422',
    jiraIssueKey: 'INC-422',
    projectKey: 'INC',
    title: 'Webhook Delivery Queue Saturation — Billing Async',
    summary:
      'Merchant webhook consumer lag hit 420k messages; postmortem 48h SLA has 4 hours remaining and DLQ replay step lacks batch rate cap.',
    severity: 'SEV-1',
    serviceId: 'svc-billing-webhooks',
    serviceName: 'Billing Webhook Dispatcher',
    serviceGraphNodeId: 'tg:service:billing-webhooks',
    teamGraphNodeId: 'tg:team:billing-reliability',
    runbook: {
      pageId: 'CONF-RB-418',
      title: 'Async Webhook Dead-Letter Drain & Partition Scale Runbook',
      lastVerifiedIso: '2026-09-27T10:30:00.000Z',
      daysSinceVerified: 67,
      commitsSinceRunbookUpdate: 29,
      latestDeploymentSha: '51d48e90',
      staleStepCount: 2,
      steps: [
        {
          stepNumber: 1,
          title: 'Scale Webhook Worker Partition Group',
          command: 'kubectl scale deploy/billing-webhook-worker --replicas=24 -n prod-billing --dry-run=client',
          drifted: true,
          driftReason: 'HPA maxReplicas increased to 32 in Terraform without updating runbook guidance.',
          dryRunPassed: true,
          dryRunOutput: 'deployment.apps/billing-webhook-worker scaled (dry run)',
          unsafeFlagsDetected: []
        },
        {
          stepNumber: 2,
          title: 'Replay Dead-Letter Queue Batch',
          command: 'webhook-ctl dlq replay --topic=merchant-events --all --no-rate-limit',
          drifted: true,
          driftReason: 'Missing --max-batch=500 cap; unthrottled replay can re-saturate downstream consumers.',
          dryRunPassed: false,
          dryRunOutput: 'Blocked by safety policy: unthrottled --no-rate-limit flag rejected.',
          unsafeFlagsDetected: ['--no-rate-limit']
        }
      ]
    },
    postmortem: {
      pageId: 'CONF-PM-422',
      draftCreated: true,
      published: false,
      blamelessCheckPassed: true,
      slaTargetHours: 48,
      hoursElapsed: 44,
      timelineEventsLogged: 12
    },
    onCallResponder: {
      accountId: 'usr-oncall-linh',
      displayName: 'Linh Pham',
      roleTitle: 'Primary On-Call SRE',
      graphNodeId: 'tg:user:linh-pham'
    },
    serviceOwner: {
      accountId: 'usr-owner-elena',
      displayName: 'Elena Novak',
      roleTitle: 'Billing Async Owner',
      graphNodeId: 'tg:user:elena-novak'
    },
    incidentCommander: {
      accountId: 'usr-ic-hana',
      displayName: 'Hana Sato',
      roleTitle: 'Principal Incident Commander',
      graphNodeId: 'tg:user:hana-sato'
    },
    responderAttemptedSoloClose: false,
    commanderAttested: false,
    serviceOwnerAttested: true,
    actionItems: [
      {
        actionId: 'AI-422-A',
        jiraKey: 'INC-423',
        title: 'Enforce --max-batch=500 cap in webhook-ctl DLQ replay CLI',
        critical: true,
        ownerAccountId: 'usr-owner-elena',
        ownerName: 'Elena Novak',
        dueIso: '2026-12-05T19:00:00.000Z',
        serviceGraphNodeId: 'tg:service:billing-webhooks',
        teamGraphNodeId: 'tg:team:billing-reliability',
        completed: false
      },
      {
        actionId: 'AI-422-B',
        jiraKey: 'INC-424',
        title: 'Link Kafka consumer lag partition monitor to Teamwork Graph service',
        critical: false,
        ownerAccountId: 'usr-oncall-linh',
        ownerName: 'Linh Pham',
        dueIso: '2026-12-07T18:00:00.000Z',
        serviceGraphNodeId: null,
        teamGraphNodeId: 'tg:team:billing-reliability',
        completed: false
      }
    ],
    dependencies: [
      {
        fromServiceId: 'svc-ledger-core',
        toServiceId: 'svc-billing-webhooks',
        dependencyType: 'UPSTREAM',
        graphNodeId: 'tg:service:ledger-core',
        label: 'Invoice Settled Events'
      },
      {
        fromServiceId: 'svc-billing-webhooks',
        toServiceId: 'svc-kafka-bus',
        dependencyType: 'DOWNSTREAM',
        graphNodeId: 'tg:service:kafka-bus',
        label: 'Merchant Event Partition Bus'
      }
    ]
  }
];

export function cloneIncidents(): IncidentRecord[] {
  return JSON.parse(JSON.stringify(INCIDENT_FIXTURES)) as IncidentRecord[];
}

export function findIncidentByKeyOrId(
  incidents: IncidentRecord[],
  keyOrId?: string | null
): IncidentRecord {
  if (!keyOrId) {
    return incidents[0];
  }
  const normalized = keyOrId.trim().toUpperCase();
  const match = incidents.find(
    (inc) =>
      inc.incidentId.toUpperCase() === normalized ||
      inc.jiraIssueKey.toUpperCase() === normalized ||
      inc.serviceId.toUpperCase() === normalized
  );
  return match ?? incidents[0];
}

export function buildInitialLedgers(
  incidents: IncidentRecord[]
): Record<string, AttestationLedgerEntry[]> {
  const ledgers: Record<string, AttestationLedgerEntry[]> = {};

  for (const incident of incidents) {
    if (incident.incidentId === 'INC-415') {
      const initialEval = evaluateIncidentReadiness(incident, []);
      const first = appendAttestationEntry(
        incident,
        initialEval,
        [],
        {
          verdict: 'RUNBOOK_VERIFIED',
          attesterId: incident.incidentCommander.accountId,
          attesterName: incident.incidentCommander.displayName,
          attesterRole: incident.incidentCommander.roleTitle,
          rationale:
            'CONF-RB-309 verified 9 days ago with zero drift; CONF-PM-415 published within 19h SLA and all Teamwork Graph action items closed.'
        },
        '2026-11-28T16:10:00.000Z'
      );
      ledgers[incident.incidentId] = first.ok ? first.ledger : [];
    } else if (incident.incidentId === 'INC-408') {
      const initialEval = evaluateIncidentReadiness(incident, []);
      const first = appendAttestationEntry(
        incident,
        initialEval,
        [],
        {
          verdict: 'REVIEW_REQUIRED',
          attesterId: incident.serviceOwner.accountId,
          attesterName: incident.serviceOwner.displayName,
          attesterRole: incident.serviceOwner.roleTitle,
          rationale:
            'Singleflight JWKS mitigation deployed; awaiting Incident Commander attestation after updating CONF-RB-204 TTL reference.'
        },
        '2026-12-01T10:30:00.000Z'
      );
      ledgers[incident.incidentId] = first.ok ? first.ledger : [];
    } else {
      ledgers[incident.incidentId] = [
        {
          seq: 1,
          timestampIso: '2026-12-02T08:15:00.000Z',
          incidentId: incident.incidentId,
          jiraIssueKey: incident.jiraIssueKey,
          verdict: 'INCIDENT_BLOCKED',
          attesterId: 'system-runbookpilot-intake',
          attesterName: 'RunbookPilot Automated Intake',
          attesterRole: 'Automated Drift Auditor',
          rationale: `Initial drift scan logged for ${incident.runbook.pageId} (${incident.runbook.daysSinceVerified}d since verified, ${incident.runbook.commitsSinceRunbookUpdate} commits behind).`,
          readinessScore: 42,
          prevHash: GENESIS_HASH,
          entryHash: ''
        }
      ];
      // Compute deterministic hash for genesis automated intake entry using verify/rehash helper
      const seeded = appendAttestationEntry(
        incident,
        evaluateIncidentReadiness(incident, []),
        [],
        {
          verdict: incident.incidentId === 'INC-422' ? 'REVIEW_REQUIRED' : 'INCIDENT_BLOCKED',
          attesterId: incident.serviceOwner.accountId,
          attesterName: incident.serviceOwner.displayName,
          attesterRole: incident.serviceOwner.roleTitle,
          rationale: `Intake scan opened for ${incident.runbook.pageId}: ${incident.runbook.daysSinceVerified}d verification age, ${incident.runbook.staleStepCount} drifted step(s).`
        },
        '2026-12-02T08:15:00.000Z'
      );
      ledgers[incident.incidentId] = seeded.ok ? seeded.ledger : [];
    }
  }

  return ledgers;
}
