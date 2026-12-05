import { timingSafeEqual } from 'node:crypto';
import {
  deriveProjectKeyFromIssue,
  evaluateCompliance,
  sanitizeEvidenceInput,
  validateIssueKey,
} from '../core/complianceEngine.js';
import * as defaultJiraService from '../services/jiraService.js';
import * as defaultStorageService from '../services/storageService.js';

function jsonResponse(statusCode, body) {
  return {
    statusCode,
    headers: { 'Content-Type': ['application/json'] },
    body: JSON.stringify(body),
  };
}

function getHeader(headers = {}, targetName) {
  const lowerTarget = targetName.toLowerCase();
  for (const [k, v] of Object.entries(headers || {})) {
    if (k.toLowerCase() === lowerTarget) {
      return Array.isArray(v) ? String(v[0] ?? '') : String(v ?? '');
    }
  }
  return '';
}

function extractPresentedSecret(headers) {
  const direct = getHeader(headers, 'x-complygate-secret').trim();
  if (direct) return direct;
  const auth = getHeader(headers, 'authorization').trim();
  const match = auth.match(/^Bearer\s+(.+)$/i);
  return match ? match[1].trim() : '';
}

function constantTimeMatch(expected, actual) {
  if (!expected || !actual) return false;
  const a = Buffer.from(String(expected), 'utf8');
  const b = Buffer.from(String(actual), 'utf8');
  if (a.length !== b.length) return false;
  return timingSafeEqual(a, b);
}

export function createCiWebhookHandler({ jiraService, storageService }) {
  async function handleCiWebhook(request = {}) {
    const method = String(request?.method || 'POST').toUpperCase();
    if (method !== 'POST') {
      return jsonResponse(405, { ok: false, error: 'Method not allowed. Use POST.' });
    }

    let payload;
    try {
      payload =
        typeof request.body === 'string' ? JSON.parse(request.body || '{}') : request.body || {};
    } catch {
      return jsonResponse(400, { ok: false, error: 'Invalid JSON request body.' });
    }

    let issueKey;
    try {
      issueKey = validateIssueKey(payload?.issueKey);
    } catch {
      return jsonResponse(400, {
        ok: false,
        error: 'Valid Jira issueKey is required (e.g., FIN-12).',
      });
    }

    const prefixProjectKey = deriveProjectKeyFromIssue(issueKey);
    if (!prefixProjectKey) {
      return jsonResponse(400, {
        ok: false,
        error: 'Unable to determine projectKey from issueKey.',
      });
    }

    if (
      payload?.projectKey &&
      String(payload.projectKey).trim().toUpperCase() !== prefixProjectKey
    ) {
      return jsonResponse(403, {
        ok: false,
        error: 'Payload projectKey does not match target issue project.',
      });
    }

    // Authenticate project secret BEFORE touching Jira APIs to prevent issue enumeration
    const presentedSecret = extractPresentedSecret(request.headers);
    const storedSecret = await storageService.getProjectWebhookSecret(prefixProjectKey);
    if (!constantTimeMatch(storedSecret, presentedSecret)) {
      return jsonResponse(401, {
        ok: false,
        error: 'Invalid or unconfigured project webhook secret.',
      });
    }

    const commitSuffix = payload?.commitSha
      ? ` (commit ${String(payload.commitSha).trim().slice(0, 12)})`
      : '';
    const rawSummary = String(payload?.summary || '').trim();
    let cleanEvidence;
    try {
      cleanEvidence = sanitizeEvidenceInput({
        type: payload?.evidenceType || 'CI_TEST',
        summary: rawSummary ? `${rawSummary}${commitSuffix}` : '',
        referenceUrl: payload?.referenceUrl || '',
        source: payload?.source || 'CI_PIPELINE',
        loggedBy: payload?.actor || 'CI/CD Pipeline',
      });
    } catch (err) {
      return jsonResponse(400, {
        ok: false,
        error: err?.message || 'Invalid evidence payload.',
      });
    }

    let issue;
    let remoteLinks;
    try {
      ({ issue, remoteLinks } = await jiraService.getIssueWithLinksAsApp(issueKey));
    } catch {
      return jsonResponse(404, {
        ok: false,
        error: `Jira issue ${issueKey} not found.`,
      });
    }

    const actualProjectKey = String(
      issue?.fields?.project?.key || prefixProjectKey
    )
      .trim()
      .toUpperCase();
    if (actualProjectKey !== prefixProjectKey) {
      return jsonResponse(403, {
        ok: false,
        error:
          'Target issue belongs to a different Jira project; authenticate with destination project secret.',
      });
    }

    const canonicalIssueKey = String(issue?.key || issueKey).toUpperCase();
    const { entry, record } = await storageService.appendEvidence(
      canonicalIssueKey,
      cleanEvidence
    );

    const projectConfig = await storageService.getProjectConfig(actualProjectKey);

    const evaluation = evaluateCompliance({
      issue,
      remoteLinks,
      storedRecord: record,
      frameworkId: projectConfig.frameworkId,
      policy: projectConfig.policy,
    });

    if (typeof jiraService.syncIssueComplianceProperty === 'function') {
      await jiraService.syncIssueComplianceProperty(canonicalIssueKey, evaluation, {
        asApp: true,
      });
    }

    return jsonResponse(200, {
      ok: true,
      issueKey: evaluation.issueKey,
      score: evaluation.score,
      verdict: evaluation.verdict,
      missingItems: evaluation.missingItems,
      recordedEvidence: entry,
    });
  }

  return { handleCiWebhook };
}

const defaultWebhook = createCiWebhookHandler({
  jiraService: defaultJiraService,
  storageService: defaultStorageService,
});

export const handleCiWebhook = defaultWebhook.handleCiWebhook;
