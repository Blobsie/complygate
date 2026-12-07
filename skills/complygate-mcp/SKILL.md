---
name: complygate-mcp
description: Pre-merge and release compliance workflow using the ComplyGate Atlassian Forge MCP server (`rovo:mcp`) to verify SOC 2 CC8.1, HIPAA, and ISO 27001 A.8.32 gates on Jira issues.
allowed-tools: evaluate-change-gate record-compliance-evidence scan-project-compliance generate-audit-pack verify-audit-trail draft-remediation-plan
---

# ComplyGate MCP Agent Skill

Use this skill whenever an AI coding agent (Cursor, Claude Desktop, VS Code Copilot, or Antigravity) prepares code changes, runs tests/security scans, or verifies release readiness against a regulated Jira ticket.

## Available MCP Tools (Exposed via `rovo:mcp`)

1. `evaluate-change-gate`
   - **Inputs:** `{ issueKey: string, frameworkId?: "SOC2_CC8_1" | "HIPAA_CHANGE" | "ISO27001_A832" }`
   - **Returns:** Risk tier (`LOW`–`CRITICAL`), score (`0`–`100`), verdict (`READY_TO_SHIP` | `WAIVED` | `CONDITIONAL_REVIEW` | `BLOCKED`), SoD status, and exact remediation steps.

2. `record-compliance-evidence`
   - **Inputs:** `{ issueKey: string, evidenceType: "CI_TEST" | "SECURITY_SCAN" | "QA_VERIFICATION" | "ROLLBACK_PLAN" | "PEER_REVIEW" | "OTHER", summary: string, referenceUrl?: string, source?: string }`
   - **Returns:** Newly logged evidence entry + updated score and verdict.

3. `scan-project-compliance`
   - **Inputs:** `{ projectKey: string, frameworkId?: string, maxResults?: number }`
   - **Returns:** Project-wide readiness KPIs and prioritized list of blocked issues.

4. `generate-audit-pack`
   - **Inputs:** `{ issueKey: string, postToJira?: boolean }`
   - **Returns:** Chained SHA-256 tamper-evident seal + Markdown Auditor Evidence Pack (and posts an ADF audit comment to Jira when `postToJira !== false`).

5. `verify-audit-trail`
   - **Inputs:** `{ issueKey: string }`
   - **Returns:** Integrity status (`VERIFIED` | `UNSEALED` | `DRIFT_DETECTED` | `TAMPERED`), SHA-256 chain validity, seal count, emergency waiver state, and peer approval provenance.

6. `draft-remediation-plan`
   - **Inputs:** `{ issueKey: string, frameworkId?: "SOC2_CC8_1" | "HIPAA_CHANGE" | "ISO27001_A832" }`
   - **Returns:** Prioritized failing controls, a framework-tailored Rollback Runbook Markdown template, and suggested `record-compliance-evidence` commands.

## Recommended Pre-Merge Agent Workflow

1. **Inspect Gate Before Coding / Merging:**
   Call `evaluate-change-gate` with the Jira `issueKey` referenced in the branch or PR.
2. **Execute & Stream Verification Evidence:**
   After running unit tests, integration checks, or SAST/dependency scans locally or in CI, call `record-compliance-evidence` with `evidenceType: "CI_TEST"` or `"SECURITY_SCAN"`, `source: "MCP_AGENT"`, and the run summary/URL.
3. **Verify Rollback & Peer Separation of Duties (SoD):**
   If `evaluate-change-gate` reports missing `Rollback / Recovery Plan` or `Separation of Duties`, halt merge and prompt the developer/reviewer to document rollback steps or obtain peer sign-off from a teammate other than the change author.
4. **Seal Audit Evidence on Release:**
   Once all controls pass, call `generate-audit-pack` to anchor a tamper-evident SHA-256 hash chain in Forge KVS and post the immutable audit pack onto the Jira ticket.
