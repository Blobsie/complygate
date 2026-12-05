# ComplyGate — Regulated Change-Control & Audit Readiness for Jira

> **Codegeist 2026** submission targeting **Apps for Specialized Industries** (*FinTech / HealthTech*), **Best Atlassian MCP Apps** (`rovo:mcp`), and **Best Rovo Agents** (`rovo:agent`).

ComplyGate brings automated **SOC 2 CC8.1**, **HIPAA**, and **ISO 27001 A.8.32** release compliance directly inside Jira — **Runs on Atlassian** eligible (100% zero external egress, zero external servers, zero paid API keys).

## Key Capabilities

1. **Jira Issue Compliance Panel (`jira:issuePanel`, UI Kit 2 Native)**
   - Automatically classifies risk (`LOW`, `MEDIUM`, `HIGH`, `CRITICAL`) from Jira priority, labels, and regulated keywords (`payment`, `ledger`, `phi`, `ephi`, `auth`, `migration`, etc.).
   - Scores 6 weighted controls (`0–100`): Scope & Risk Classification, Rollback/Recovery Plan, Verification Evidence, No Open Blockers, **Separation of Duties (SoD)**, and **Tamper-Evident SHA-256 Seal**.
   - **Hard SoD Enforcement & Emergency Break-Glass Waivers:** Flags `BLOCKED` on self-approval. For P0 incidents, Project Admins (never the change author, and never over an active SoD violation) can issue time-bound **Emergency Waivers** (`24h / 48h / 72h / 7d`) with mandatory justification (`>= 20` chars) tracked in SHA-256 seals and automatically re-evaluated upon expiry.
   - **1-Click Judge Sandbox & Production Mode Lock:** Use **Seed Demo Evidence**, **Simulate Peer Sign-Off (Demo)**, and **Reset Sandbox** (plus inline evidence removal, approver revocation, and clickable verification links) on a single-user test site — and toggle **Production Mode** (`sandboxModeEnabled: false`) to lock down demo helpers and reject simulated approvals.
   - **Project Admin RBAC & SoD Recovery:** Changing standards, policies, webhook secrets, granting/revoking waivers, or downgrading auto-detected risk requires Jira `ADMINISTER_PROJECTS`. Prior self-approval attempts are logged in `sodAttempts` and cleanly cleared from active `approvers` once an independent peer signs.
   - **Differentiated 3-Framework Rules & Live Comparison Strip:** Tailored gates for `SOC 2 CC8.1`, `HIPAA` (ePHI/security scan enforcement), and `ISO 27001 A.8.32` (stricter change-scope & formal QA/UAT/staging verification), displayed side-by-side in the **Cross-Framework Readiness** strip.

2. **Jira Workflow Gate & Auto-Seal (`jira:workflowValidator` + `jira:workflowPostFunction`)**
   - Hard-blocks Jira workflow transitions (e.g., to *Done* or *Released*) whenever an issue is `BLOCKED` or violates Policy-as-Code rules (`strictWorkflowGate`, `requireSealBeforeDone`).
   - Automatically generates a chained SHA-256 seal and posts an ADF Auditor Evidence Pack via `jira:workflowPostFunction` on release transition.

3. **Native Jira JQL Search (`jira:entityProperty`), CI/CD Webhook & Scheduled Monitors (`scheduledTrigger`)**
   - Syncs compliance metadata to `complygate.status` Jira issue properties (`complygateVerdict`, `complygateScore`, `complygateRisk`, `complygateDrift`, `complygateWaived`) for zero-config JQL search across Jira boards and filters.
   - Streams CI/SAST results from GitHub Actions / Bitbucket / GitLab using per-project encrypted webhook secrets (`kvs.setSecret` / `kvs.getSecret`).
   - Hourly `scheduledTrigger` (`complygate-waiver-monitor`) automatically flags expired emergency waivers, updates Jira JQL properties, and posts idempotent post-hoc audit reminders, while `avi:jira:updated:issue` detects post-seal compliance drift.

4. **Project Compliance Center (`jira:projectPage`, UI Kit 2 Native) & Executive Dashboard Gadget (`jira:dashboardGadget`)**
   - Live release readiness KPIs, backlog search & filters (keyword/verdict/waived/drift/risk), **Native Jira JQL Quick Queries**, **Executive Analytics** (`DonutChart` & `BarChart`), **Multi-Format Auditor Export Suite** (CSV, Markdown Release Sign-Off Report, and JSON verification bundle), **Policy & CI/CD Webhook** configuration (4-Eyes Dual Sign-Off on `CRITICAL` changes), framework switcher (`SOC2_CC8_1`, `HIPAA_CHANGE`, `ISO27001_A832`), and MCP integration guide.
   - Configurable **ComplyGate Release Readiness** Jira Dashboard Gadget (`jira:dashboardGadget` with native Edit & View UI) surfacing project KPIs, `DonutChart`, and blocked/drifted/expired-waiver items directly on company Jira Dashboards.

5. **Triple Rovo Stack (`rovo:agent` + `rovo:skill` + `rovo:mcp`)**
   - Natural-language **ComplyGate Compliance Auditor** (`rovo:agent`) bound to a native `rovo:skill` ([skills/complygate-mcp/SKILL.md](skills/complygate-mcp/SKILL.md)) and Atlassian's managed MCP server (`rovo:mcp`) exposing 6 typed Forge `action` modules (`evaluate-change-gate`, `record-compliance-evidence`, `scan-project-compliance`, `generate-audit-pack`, `verify-audit-trail`, `draft-remediation-plan`).

## Architecture

- `src/core/complianceEngine.js` — Pure, deterministic compliance evaluator (differentiated `SOC 2 CC8.1`, `HIPAA`, and `ISO 27001 A.8.32` gates, break-glass waivers, `buildRemediationPlan`), SHA-256 chained audit seal generator/verifier, chart analytics, CSV/Markdown/JSON export, and Jira ADF Audit Pack builders.
- `src/services/storageService.js` — `@forge/kvs` persistence for project frameworks, logged evidence, peer sign-off, drift history, active waiver expiry index, encrypted secrets, and hash-chained seals.
- `src/services/jiraService.js` — `@forge/api` (`api.asUser()` & `api.asApp()`) adapter for Jira Cloud issues, remote links, JQL search, `complygate.status` entity property sync, RBAC checks, and ADF comments.
- `src/triggers/workflowValidator.js` — `jira:workflowValidator` handler enforcing verdicts (`READY_TO_SHIP` / `WAIVED`), waiver expiration, and Policy-as-Code gates.
- `src/triggers/workflowPostFunction.js` — `jira:workflowPostFunction` auto-sealing & posting ADF audit packs on transition.
- `src/triggers/driftWatcher.js` — `avi:jira:updated:issue` trigger detecting post-seal compliance drift.
- `src/triggers/waiverMonitor.js` — Hourly `scheduledTrigger` handling expired break-glass waivers and post-hoc audit notifications.
- `src/triggers/ciWebhook.js` — Forge `webtrigger` receiving authenticated CI/CD evidence via `@forge/kvs` secrets.
- `src/actions/rovoActions.js` — 6 action handlers powering `rovo:agent`, `rovo:skill`, and `rovo:mcp`.
- `src/resolvers/index.js` — UI Kit 2 backend resolver.
- `src/frontend/issuePanel.jsx`, `src/frontend/projectPage.jsx` & `src/frontend/dashboardGadget.jsx` — Native `@forge/react` UI Kit 2 surfaces with `DonutChart`, `BarChart`, Executive Gadget, and Multi-Format Export Suite.

## Local Development & Verification

```powershell
# 1. Run unit tests (Node 22+ built-in test runner)
npm.cmd test

# 2. Validate Forge manifest & code
npx.cmd forge lint

# 3. Authenticate, register, deploy, and install on your Atlassian Cloud site (use a Company-Managed Jira project to attach workflow validators & post-functions)
npx.cmd forge login
npx.cmd forge register
npx.cmd forge deploy
npx.cmd forge install
```
