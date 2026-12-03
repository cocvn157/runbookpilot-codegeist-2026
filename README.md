# RunbookPilot Rovo

**On-Call Runbook Drift, Postmortem 48h SLA & Incident Remediation Verification for Atlassian Jira & Rovo**

Built for **Atlassian Codegeist 2026 — Track 1: Apps for Software Teams** (`$120,000` cash pool) + Best Rovo Agent / Skill, Best Rovo MCP Server, and Best Teamwork Graph bonus categories.

- **Live Standalone Preview (GitHub Pages):** https://cocvn157.github.io/runbookpilot-codegeist-2026/
- **HD Demo Video (Direct CDN):** https://cdn.jsdelivr.net/gh/cocvn157/runbookpilot-codegeist-2026@media/runbookpilot-demo.mp4
- **License:** MIT (`2026 Luu Quoc Trung (@cocvn157)`)

## Key Capabilities

1. **6-Gate SRE Incident & Runbook Readiness Engine (`src/engine/runbookEngine.ts`)**:
   - **Confluence Runbook Drift:** Audits `daysSinceVerified`, `commitsSinceRunbookUpdate` vs latest deployment SHA, and drifted step count.
   - **Blameless Postmortem 48h SLA:** Tracks 48-hour SLA elapsed time, blameless draft check, and remaining buffer before breach.
   - **Action-Item Owner & Teamwork Graph Link Integrity:** Ensures every critical remediation action item has a named owner and `tg:service:*` / `tg:team:*` edge.
   - **Rollback Command Safety Dry-Run:** Validates CLI dry-run exit status and blocks unguarded destructive patterns (`flushall`, `DROP TABLE`, `--force --all`, `rm -rf`, `--no-rate-limit`).
   - **Multi-Responder Quorum & Non-Commander Guard:** Strictly prevents an on-call responder from solo-closing critical SEV-1 action items or solo-attesting `RUNBOOK_VERIFIED`.
   - **FIPS 180-4 SHA-256 Attestation Ledger (`@forge/kvs`):** Hash-chained executive/commander signoffs with live tamper-detection drill and Markdown / Jira ADF v1 export.

2. **Interactive What-If Remediation Playbook Simulator (`src/engine/playbookSimulator.ts`)**:
   - Test patching stale runbook steps, verifying runbooks against latest cluster deploys, locking the 48h postmortem SLA, binding orphaned action items, sanitizing rollback CLI flags, and adding independent Incident Commander quorum without mutating Forge storage.

3. **Atlassian Forge Modules (`manifest.yml`)**:
   - `jira:issuePanel` (`RunbookPilot Incident & Runbook Gate`)
   - `jira:projectPage` (`On-Call Runbook Drift & Postmortem SLA Desk`)
   - `rovo:agent` (`RunbookPilot Incident Co-Pilot`)
   - `rovo:skill` (`skills/runbookpilot-incident-skill/SKILL.md`)
   - `rovo:mcp` (`RunbookPilot MCP Server`) with 4 `action` definitions: `audit-runbook-drift`, `simulate-remediation-playbook`, `verify-postmortem-sla`, and `record-commander-attestation`.

## Local Development & Verification

```powershell
npm.cmd install --prefer-offline
npm.cmd run build
npm.cmd run test
npm.cmd run typecheck
npm.cmd run validate:manifest
npm.cmd run lint:forge
```

## Deploy to Shared 90-Day Atlassian Forge Site (PowerShell)

```powershell
forge login
npm.cmd run build
npm.cmd run validate:manifest
forge register --name "RunbookPilot Rovo"
forge deploy -e development
forge install --site <your-90day-site>.atlassian.net --product jira --environment development
```
