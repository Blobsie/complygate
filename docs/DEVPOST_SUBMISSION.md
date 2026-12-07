# Codegeist 2026 — Devpost Submission Package (ComplyGate)

## Submission Metadata
- **Project Name:** ComplyGate — Regulated Change-Control & Audit Readiness for Jira
- **GitHub Repository:** https://github.com/Blobsie/complygate
- **Forge App ID:** `ari:cloud:ecosystem::app/821bba3d-7028-4086-a945-1a96920d1dcb` (Production `2.0.0`, Verified **Runs on Atlassian** Eligible)
- **Cover Banner:** `docs/complygate-cover.jpg`
- **Main Category:** Apps for Specialized Industries (FinTech, HealthTech, Regulated SaaS)
- **Bonus Categories Eligible:**
  - Best Atlassian MCP Apps (`rovo:mcp` + `rovo:skill` + `skills/complygate-mcp/SKILL.md` + 6 typed actions)
  - Best Rovo Agents (`rovo:agent` + `rovo:skill` + 6 `action` modules)

---

## Elevator Pitch
Automated SOC 2 CC8.1, HIPAA & ISO 27001 release gates inside Jira—enforcing peer separation of duties, streaming CI/security evidence via Atlassian MCP, and sealing SHA-256 audit packs with Rovo.

## Inspiration & Problem
FinTech and HealthTech engineering teams ship daily, yet compliance evidence for **SOC 2 CC8.1**, **HIPAA**, and **ISO 27001 A.8.32** is still collected manually in spreadsheets right before an audit. Worse, teams often miss subtle release blockers—like missing rollback runbooks on high-risk payment/ePHI changes or accidental self-approvals that violate **Separation of Duties (SoD)**—until weeks later.

## What ComplyGate Does
- **Context-Aware Readiness Gate (Jira Issue Panel):** Evaluates every Jira issue in real time across 6 weighted controls (Scope & Risk Tier, Rollback/Recovery Plan, CI/Security Verification, Open Blockers, Separation of Duties, and Tamper-Evident Audit Seal) to produce a `0–100` score, `READY_TO_SHIP` / `WAIVED` / `CONDITIONAL_REVIEW` / `BLOCKED` verdict, and a live **Cross-Framework Readiness** comparison strip (`SOC 2 CC8.1` vs `HIPAA` vs `ISO 27001 A.8.32`).
- **Hard Separation-of-Duties Guard, Emergency Break-Glass Waivers & Workflow Gate (`jira:workflowValidator` + `jira:workflowPostFunction` + `scheduledTrigger`):** Detects self-approval violations, supports configurable **4-Eyes Dual Peer Sign-Off** on `CRITICAL` changes, enables Project Admins (never the author, never masking SoD) to issue time-bound P0 **Emergency Waivers** monitored hourly for expiry alerts, blocks Jira transitions when `BLOCKED` or unsealed (Policy-as-Code), and auto-seals + posts an ADF audit pack on transition via `jira:workflowPostFunction`.
- **Native Jira JQL Indexing (`jira:entityProperty`) via Runs-on-Atlassian MCP Pipeline:** Exposes `complygateVerdict`, `complygateScore`, `complygateRisk`, `complygateDrift`, and `complygateWaived` directly in Jira Issue Search & Boards without custom-field setup, while AI coding agents and CI/CD pipelines stream test/SAST evidence via `rovo:mcp` with zero external egress.
- **Automatic Post-Seal Drift Watcher (`avi:jira:updated:issue`):** Continuously watches sealed tickets for edits that invalidate the SHA-256 audit state and alerts reviewers immediately.
- **Project Compliance Center (`jira:projectPage`) & Executive Dashboard Gadget (`jira:dashboardGadget`):** Executive KPIs, searchable & filterable backlog, Jira JQL Quick Queries, UI Kit 2 `DonutChart` & `BarChart` analytics, **Multi-Format Auditor Export Suite** (CSV, Markdown Release Sign-Off Report, JSON bundle), Policy-as-Code governance settings, and a configurable Jira Dashboard Gadget.
- **Complete Triple Rovo Stack (`rovo:agent` + `rovo:skill` + `rovo:mcp`):** 6 typed Forge actions (`evaluate-change-gate`, `record-compliance-evidence`, `scan-project-compliance`, `generate-audit-pack`, `verify-audit-trail`, `draft-remediation-plan`) plus native `skills/complygate-mcp/SKILL.md`.
- **Tamper-Evident SHA-256 Audit Seals:** Chains every sealed snapshot (`previousHash` → `hash`) in Forge KVS and posts a structured Jira ADF Auditor Evidence Pack comment.

- **Zero-Config Setup & Runs on Atlassian (Zero External Egress):**
  ComplyGate runs **100% natively on Atlassian Forge** (`nodejs22.x`, `@forge/react` UI Kit 2 with Charts, `@forge/kvs`, `jira:dashboardGadget`, `jira:entityProperty`, `jira:workflowValidator`, `jira:workflowPostFunction`, `trigger`, `scheduledTrigger`, `rovo:agent`, `rovo:skill`, `rovo:mcp`) — verified **Runs on Atlassian** eligible with **zero external egress**, **no external servers**, and **Project Admin RBAC**. Use the **Judge Sandbox** bar (**Seed Demo Evidence**, **Simulate Peer Sign-Off (Demo)**, and **Reset Sandbox**) inside a **Company-Managed Jira Project** to test the entire compliance, workflow-blocking, drift, and sealing lifecycle in seconds (and flip off Sandbox in Project Policy for Production Mode).
- **Three Differentiated Frameworks (`SOC 2 CC8.1`, `HIPAA`, `ISO 27001 A.8.32`):**
  Each standard enforces tailored controls—`HIPAA` requires a `SECURITY_SCAN` or explicit ePHI/encryption safeguard note alongside CI tests, while `ISO 27001 A.8.32` requires stricter change scope (`>= 60` chars or explicit risk override) and formal `QA_VERIFICATION` or paired CI + UAT/staging/security evidence.

---

## 60-Second Judge Testing Guide (Company-Managed Jira Project)
1. **Trigger SoD + Hard Workflow Block:** Open a high-risk issue (e.g., *Update payment ledger & ePHI encryption*), click **Record Peer Sign-Off** as the author → see `BLOCKED` (**SoD Violation**), and transition to *Done* → `jira:workflowValidator` physically blocks the Jira transition.
2. **Remediate or Grant Break-Glass Waiver + JQL Check:** Click **Seed Demo Evidence** + **Simulate Peer Sign-Off (Demo)** (or open **Break-Glass Waiver (Admin)** for a 24h emergency waiver), then query `complygateVerdict = "READY_TO_SHIP"` or `complygateWaived = "true"` in Jira Issue Search.
3. **Seal SHA-256 Audit Pack & Trigger Drift Watcher:** Click **Seal & Post Audit Pack** (`100/100`), verify the immutable ADF comment, then edit the ticket description to watch `avi:jira:updated:issue` flag **Post-Seal Compliance Drift** (`complygateDrift = "true"`).
4. **Rovo Chat, MCP & Dashboard:** Ask **ComplyGate Compliance Auditor** in Rovo Chat (`scan-project-compliance`, `draft-remediation-plan`), explore **ComplyGate Compliance Center** exports (CSV/Markdown/JSON), and add the **ComplyGate Release Readiness** Jira Dashboard Gadget.

---

## 3.5-Minute Demo Video Script

- **0:00 – 0:30 | Hook & Problem**
  - Show a high-risk FinTech/HealthTech Jira ticket (*Update payment ledger & ePHI encryption*). Explain why compliance teams fail SOC 2 / HIPAA / ISO 27001 audits: scattered evidence, missing rollback plans, and undetected self-approvals.
- **0:30 – 1:25 | Scene 1: SoD Trap & Hard Jira Workflow Gate**
  - Open **ComplyGate Readiness** panel showing live score + **Cross-Framework** readiness (`SOC 2 CC8.1` vs `HIPAA` vs `ISO 27001`).
  - Click **Record Peer Sign-Off** as the author → show **SoD Violation** (`BLOCKED`). Try transitioning to *Done* → `jira:workflowValidator` blocks Jira directly with an inline policy reason.
- **1:25 – 2:15 | Scene 2: Rovo/MCP Remediation, Emergency Waiver & JQL**
  - In **Rovo Chat** / MCP agent, ask ComplyGate to run `draft-remediation-plan` and `record-compliance-evidence` (or use **Judge Sandbox** 1-click seed + peer sign-off), briefly show **Break-Glass Waiver (Admin)**, and show native JQL search (`complygateVerdict`, `complygateWaived`).
- **2:15 – 2:55 | Scene 3: SHA-256 Seal Chain, ADF Audit Pack & Drift Watcher**
  - Click **Seal & Post Audit Pack** → highlight the compact **SHA-256 Hash Chain History** table (`100/100`) and generated ADF Jira comment.
  - Edit the issue description post-seal → show the `avi:jira:updated:issue` trigger flagging **Post-Seal Compliance Drift** (`complygateDrift = "true"`).
- **2:55 – 3:30 | Scene 4: Compliance Center Exports & Executive Dashboard Gadget**
  - Open **ComplyGate Compliance Center** → switch standards, show `DonutChart` / `BarChart` analytics, **Multi-Format Auditor Export Suite** (CSV / Markdown / JSON), **ComplyGate Release Readiness** Jira Dashboard Gadget, and recap **100% Native Runs on Atlassian (Zero Egress)**.
