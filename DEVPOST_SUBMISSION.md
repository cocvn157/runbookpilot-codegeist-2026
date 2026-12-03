# Atlassian Codegeist 2026 Submission — RunbookPilot Rovo

- **App Name:** RunbookPilot Rovo
- **Primary Track:** Track 1 — Apps for Software Teams (`$120,000` prize pool)
- **Bonus Categories Targeted (`$1,500` each):**
  - Best Rovo Agent & Skill (`rovo:agent` + `rovo:skill`)
  - Best Rovo MCP Server Integration (`rovo:mcp` + 4 Forge `action` modules)
  - Best Teamwork Graph Integration (`read:graph:user:atlassian`, `read:graph:team:atlassian`, `read:graph:issue:jira`, `read:graph:page:confluence`)
- **Submission Deadline:** December 23, 2026 (`03:00 VN`)

## Problem Statement

During high-severity production incidents, on-call SREs frequently discover that Confluence failover runbooks have silently drifted behind dozens of cluster deployments, contain deprecated APIs or unsafe unthrottled CLI commands (`--force --all`, `flushall`, `--no-rate-limit`), miss the 48-hour blameless postmortem SLA, or leave critical remediation action items orphaned without Teamwork Graph service ownership. Worse, incident tickets can be closed by the same responder without independent Incident Commander verification.

## What RunbookPilot Rovo Delivers

1. **Jira Issue Panel & Project Page (`RunbookPilot Incident & Runbook Gate` / `On-Call Runbook Drift & Postmortem SLA Desk`):**
   - Evaluates every production incident across 6 deterministic SRE readiness gates (`0–100`) and assigns `RUNBOOK_VERIFIED`, `REVIEW_REQUIRED`, or `INCIDENT_BLOCKED`.
   - Inspects every rollback CLI step for dry-run exit readiness and unsafe destructive command patterns.
2. **Non-Destructive What-If Remediation Playbook Simulator:**
   - Models patching stale runbook steps, resetting drift verification age, publishing the blameless postmortem to lock the 48h SLA clock, assigning orphaned action items to Service Owners, sanitizing unsafe CLI flags, and establishing independent Incident Commander quorum in real time.
3. **Teamwork Graph Service Dependency & Non-Commander Quorum Guard:**
   - Renders a cycle-free `900×300` SVG dependency and quorum topology (`On-Call Responder -> Service -> Confluence Runbook / Postmortem -> Action Owners -> Incident Commander`) and blocks on-call responders from solo-attesting critical SEV-1 closures.
4. **Rovo Agent (`RunbookPilot Incident Co-Pilot`), Rovo Skill & MCP Server:**
   - Exposes 4 Forge actions (`audit-runbook-drift`, `simulate-remediation-playbook`, `verify-postmortem-sla`, `record-commander-attestation`) with grounded 5-step reasoning traces citing Jira keys, Confluence IDs, and Teamwork Graph URNs.
5. **FIPS 180-4 SHA-256 Commander Attestation Ledger & ADF v1 Export:**
   - Persists hash-chained attestations in `@forge/kvs`, includes a live Tamper Detection Drill, and exports incident readiness packets to Markdown or Atlassian Jira ADF v1 JSON.

## Forge Deployment Steps (Shared 90-Day Developer Site — PowerShell)

RunbookPilot Rovo uses a synthetic placeholder app ID in `manifest.yml` (`ari:cloud:ecosystem::app/00000000-0000-4000-8000-000000000000`) and deploys cleanly alongside existing entries on your shared 90-day Atlassian developer site:

```powershell
# 1. Authenticate Forge CLI
forge login

# 2. Build Custom UI bundle & run 50 tests + Forge AST lint
npm.cmd run build
npm.cmd run test
npm.cmd run validate:manifest

# 3. Register a new Forge App ID into manifest.yml, deploy, and install into Jira
forge register --name "RunbookPilot Rovo"
forge deploy -e development
forge install --site <your-90day-site>.atlassian.net --product jira --environment development
```

## Links

- **GitHub Repository:** https://github.com/cocvn157/runbookpilot-codegeist-2026
- **Live Standalone App (GitHub Pages):** https://cocvn157.github.io/runbookpilot-codegeist-2026/
- **HD Demo Video (Direct CDN):** https://cdn.jsdelivr.net/gh/cocvn157/runbookpilot-codegeist-2026@media/runbookpilot-demo.mp4
