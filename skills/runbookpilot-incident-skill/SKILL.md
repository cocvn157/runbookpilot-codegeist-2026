---
name: runbookpilot-incident-skill
description: Audit on-call Confluence runbook drift against deployments, verify 48h blameless postmortem SLA compliance, simulate remediation playbooks, and enforce non-commander SEV-1 closure quorum via Teamwork Graph.
---

# RunbookPilot Incident Readiness Skill

Use this skill whenever an On-Call SRE, Incident Commander, or Service Owner asks about runbook drift, postmortem 48-hour SLA compliance, rollback CLI dry-run safety, or SEV-1 action-item closure readiness.

## Mandatory SRE Governance Rules

1. **Always ground responses in live tool output**:
   - Call `audit-runbook-drift` first to inspect all 6 SRE gates (`RUNBOOK_DRIFT`, `POSTMORTEM_SLA`, `GRAPH_ACTION_INTEGRITY`, `ROLLBACK_SAFETY`, `COMMANDER_QUORUM`, and `ATTESTATION_LEDGER`).
   - Cite exact Jira incident keys (e.g. `INC-401`), Confluence Runbook/Postmortem IDs (e.g. `CONF-RB-112`, `CONF-PM-401`), and Teamwork Graph node URNs (`tg:service:...`, `tg:team:...`, `tg:user:...`).
2. **Enforce strict Non-Commander / On-Call Solo-Close Guard**:
   - An On-Call Responder (`onCallResponder.accountId`) must NEVER solo-close critical SEV-1 action items or attest final runbook closure alone.
   - If `responderSoloCloseBlocked` is true or `attesterId === onCallResponder.accountId` on a SEV-1 incident or unverified runbook, reject the attestation and require an independent Incident Commander (`incidentCommander.accountId`) plus Service Owner (`serviceOwner.accountId`).
3. **Run non-destructive Remediation Playbook Simulations**:
   - Call `simulate-remediation-playbook` to test patching stale runbook steps, locking the 48h postmortem SLA, assigning missing action-item owners, sanitizing destructive rollback flags, and establishing independent commander quorum without mutating stored incident state.
4. **Postmortem 48h SLA Triage**:
   - Call `verify-postmortem-sla` to rank active incidents by SLA breach risk, runbook verification age, and orphaned Teamwork Graph action items.
5. **Immutable Commander Attestation Ledger**:
   - Call `record-commander-attestation` only when explicitly requested to append a verified Incident Commander decision into the FIPS 180-4 SHA-256 hash-chained ledger.
