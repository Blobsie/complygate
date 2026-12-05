import test from 'node:test';
import assert from 'node:assert/strict';
import { createCiWebhookHandler } from '../src/triggers/ciWebhook.js';

function makeIssue() {
  return {
    key: 'FIN-12',
    fields: {
      summary: 'Harden OAuth2 token refresh rotation',
      description:
        'Rotates refresh tokens on every exchange with feature-flag rollback in staging.',
      priority: { name: 'High' },
      labels: ['auth'],
      assignee: { accountId: 'dev-1', displayName: 'Alice Dev' },
      issuelinks: [],
      comment: { comments: [] },
      project: { key: 'FIN' },
    },
  };
}

test('ciWebhook enforces POST, authenticates project secret, and logs CI evidence', async () => {
  let storedRecord = {
    evidence: [],
    approver: { accountId: 'peer-2', displayName: 'Peer', signedAt: '2026-12-05T10:00:00Z' },
    approvers: [{ accountId: 'peer-2', displayName: 'Peer', signedAt: '2026-12-05T10:00:00Z' }],
    seals: [],
    driftEvents: [],
  };

  const { handleCiWebhook } = createCiWebhookHandler({
    jiraService: {
      async getIssueWithLinksAsApp() {
        return { issue: makeIssue(), remoteLinks: [] };
      },
    },
    storageService: {
      async getProjectWebhookSecret(projectKey) {
        return projectKey === 'FIN' ? 'cg_wh_test_secret_12345' : null;
      },
      async getProjectConfig() {
        return { frameworkId: 'SOC2_CC8_1', policy: {} };
      },
      async appendEvidence(_issueKey, entry) {
        const nextEntry = { id: 'ev-ci-1', ...entry };
        storedRecord = { ...storedRecord, evidence: [...storedRecord.evidence, nextEntry] };
        return { entry: nextEntry, record: storedRecord };
      },
    },
  });

  const getRes = await handleCiWebhook({ method: 'GET' });
  assert.equal(getRes.statusCode, 405);

  const badAuthRes = await handleCiWebhook({
    method: 'POST',
    headers: { 'x-complygate-secret': ['wrong-secret'] },
    body: JSON.stringify({ issueKey: 'FIN-12', summary: 'CI passed' }),
  });
  assert.equal(badAuthRes.statusCode, 401);

  const okRes = await handleCiWebhook({
    method: 'POST',
    headers: { 'X-ComplyGate-Secret': ['cg_wh_test_secret_12345'] },
    body: JSON.stringify({
      issueKey: 'FIN-12',
      evidenceType: 'CI_TEST',
      summary: 'GitHub Actions suite passed',
      commitSha: 'abcdef1234567890',
      referenceUrl: 'https://github.com/org/repo/actions/runs/999',
      source: 'GITHUB_ACTIONS',
    }),
  });
  assert.equal(okRes.statusCode, 200);
  const parsed = JSON.parse(okRes.body);
  assert.equal(parsed.ok, true);
  assert.equal(parsed.verdict, 'READY_TO_SHIP');
  assert.equal(parsed.score, 90);
  assert.match(parsed.recordedEvidence.summary, /commit abcdef123456/);
});

test('ciWebhook blocks cross-project projectKey spoofing (403) and unknown Jira issues (404) before KVS write', async () => {
  let appendCalled = false;
  const { handleCiWebhook } = createCiWebhookHandler({
    jiraService: {
      async getIssueWithLinksAsApp(issueKey) {
        if (issueKey === 'FIN-12') {
          return { issue: makeIssue(), remoteLinks: [] };
        }
        throw new Error('Issue not found');
      },
    },
    storageService: {
      async getProjectWebhookSecret(projectKey) {
        return projectKey === 'DEV' ? 'dev-secret' : 'fin-secret';
      },
      async appendEvidence() {
        appendCalled = true;
        return { entry: {}, record: {} };
      },
    },
  });

  const spoofRes = await handleCiWebhook({
    method: 'POST',
    headers: { 'x-complygate-secret': 'dev-secret' },
    body: JSON.stringify({
      projectKey: 'DEV',
      issueKey: 'FIN-12',
      summary: 'Spoofed evidence',
    }),
  });
  assert.equal(spoofRes.statusCode, 403);
  assert.equal(appendCalled, false);

  const missingRes = await handleCiWebhook({
    method: 'POST',
    headers: { 'x-complygate-secret': 'fin-secret' },
    body: JSON.stringify({
      issueKey: 'FIN-99999',
      summary: 'Non-existent issue',
    }),
  });
  assert.equal(missingRes.statusCode, 404);
  assert.equal(appendCalled, false);
});

test('ciWebhook authenticates secret before calling Jira (prevents issue enumeration), blocks moved-issue mismatch (403) and javascript: URLs (400)', async () => {
  let jiraCalled = false;
  let appendCalled = false;

  const { handleCiWebhook } = createCiWebhookHandler({
    jiraService: {
      async getIssueWithLinksAsApp() {
        jiraCalled = true;
        return {
          issue: {
            key: 'FIN-12',
            fields: { project: { key: 'SEC' }, summary: 'Moved', description: 'Desc' },
          },
          remoteLinks: [],
        };
      },
    },
    storageService: {
      async getProjectWebhookSecret() {
        return 'fin-secret';
      },
      async appendEvidence() {
        appendCalled = true;
        return { entry: {}, record: {} };
      },
    },
  });

  // Wrong secret must return 401 WITHOUT calling Jira
  const unauthRes = await handleCiWebhook({
    method: 'POST',
    headers: { 'x-complygate-secret': 'wrong' },
    body: JSON.stringify({ issueKey: 'FIN-12', summary: 'CI passed' }),
  });
  assert.equal(unauthRes.statusCode, 401);
  assert.equal(jiraCalled, false);
  assert.equal(appendCalled, false);

  // Dangerous referenceUrl must return 400 WITHOUT calling Jira
  const badUrlRes = await handleCiWebhook({
    method: 'POST',
    headers: { 'x-complygate-secret': 'fin-secret' },
    body: JSON.stringify({
      issueKey: 'FIN-12',
      summary: 'CI passed',
      referenceUrl: 'javascript:alert(1)',
    }),
  });
  assert.equal(badUrlRes.statusCode, 400);
  assert.equal(jiraCalled, false);
  assert.equal(appendCalled, false);

  // Moved issue belonging to SEC cannot be updated using FIN secret
  const movedRes = await handleCiWebhook({
    method: 'POST',
    headers: { 'x-complygate-secret': 'fin-secret' },
    body: JSON.stringify({ issueKey: 'FIN-12', summary: 'CI passed' }),
  });
  assert.equal(movedRes.statusCode, 403);
  assert.equal(jiraCalled, true);
  assert.equal(appendCalled, false);
});

test('ciWebhook supports Jira project keys containing underscores (e.g., FIN_OPS-12)', async () => {
  let storedRecord = {
    evidence: [],
    approver: { accountId: 'peer-2', displayName: 'Peer', signedAt: '2026-12-05T10:00:00Z' },
    approvers: [{ accountId: 'peer-2', displayName: 'Peer', signedAt: '2026-12-05T10:00:00Z' }],
    seals: [],
    driftEvents: [],
  };
  const { handleCiWebhook } = createCiWebhookHandler({
    jiraService: {
      async getIssueWithLinksAsApp() {
        return {
          issue: {
            key: 'FIN_OPS-12',
            fields: {
              summary: 'Update ACH routing',
              description: 'Updates ACH routing with feature flag rollback in staging.',
              priority: { name: 'Medium' },
              labels: [],
              issuelinks: [],
              comment: { comments: [] },
              project: { key: 'FIN_OPS' },
            },
          },
          remoteLinks: [],
        };
      },
    },
    storageService: {
      async getProjectWebhookSecret(projectKey) {
        return projectKey === 'FIN_OPS' ? 'finops-secret' : null;
      },
      async getProjectConfig() {
        return { frameworkId: 'SOC2_CC8_1', policy: {} };
      },
      async appendEvidence(_k, entry) {
        const nextEntry = { id: 'e-1', ...entry };
        storedRecord = { ...storedRecord, evidence: [...storedRecord.evidence, nextEntry] };
        return { entry: nextEntry, record: storedRecord };
      },
    },
  });

  const res = await handleCiWebhook({
    method: 'POST',
    headers: { 'x-complygate-secret': 'finops-secret' },
    body: JSON.stringify({ issueKey: 'FIN_OPS-12', summary: 'CI tests green' }),
  });
  assert.equal(res.statusCode, 200);
  const body = JSON.parse(res.body);
  assert.equal(body.issueKey, 'FIN_OPS-12');
  assert.equal(body.verdict, 'READY_TO_SHIP');
});
