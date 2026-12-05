import test from 'node:test';
import assert from 'node:assert/strict';
import { createWorkflowPostFunction } from '../src/triggers/workflowPostFunction.js';

function makeIssue() {
  return {
    key: 'FIN-55',
    fields: {
      summary: 'Enable wire payout rate limiter',
      description:
        'Adds per-tenant rate limiting on wire payout endpoint with feature-flag rollback.',
      priority: { name: 'High' },
      labels: ['payment'],
      assignee: { accountId: 'dev-1', displayName: 'Alice Dev' },
      issuelinks: [],
      comment: { comments: [] },
      project: { key: 'FIN' },
    },
  };
}

test('workflowPostFunction auto-seals unsealed ticket, posts ADF comment, and skips idempotently on second run', async () => {
  let record = {
    evidence: [{ id: 'e1', type: 'CI_TEST', summary: 'Passed 40 tests' }],
    approver: { accountId: 'peer-2', displayName: 'Dana Peer', signedAt: '2026-12-05T10:00:00Z' },
    approvers: [{ accountId: 'peer-2', displayName: 'Dana Peer', signedAt: '2026-12-05T10:00:00Z' }],
    seals: [],
    driftEvents: [{ detectedAt: '2026-12-05T10:01:00Z' }],
  };
  const posted = [];

  const { autoSealOnTransition } = createWorkflowPostFunction({
    jiraService: {
      async getIssueWithLinksAsApp() {
        return { issue: makeIssue(), remoteLinks: [] };
      },
      async postAuditCommentAsApp(issueKey, adfBody) {
        posted.push({ issueKey, adfBody });
        return { id: 'c-1' };
      },
    },
    storageService: {
      async getProjectConfig() {
        return { frameworkId: 'SOC2_CC8_1', policy: {} };
      },
      async getIssueRecord() {
        return record;
      },
      async appendSeal(_key, seal) {
        record = { ...record, seals: [...record.seals, seal] };
        return record;
      },
      async clearDriftEvents() {
        record = { ...record, driftEvents: [] };
        return record;
      },
    },
  });

  const first = await autoSealOnTransition({ issue: { key: 'FIN-55' } });
  assert.equal(first.sealed, true);
  assert.equal(first.score, 100);
  assert.equal(first.verdict, 'READY_TO_SHIP');
  assert.equal(posted.length, 1);
  assert.equal(record.driftEvents.length, 0);

  const second = await autoSealOnTransition({ issue: { key: 'FIN-55' } });
  assert.equal(second.skipped, true);
  assert.equal(second.reason, 'already_sealed');
  assert.equal(posted.length, 1);
});

test('workflowPostFunction refuses to auto-seal when issue verdict is BLOCKED', async () => {
  let sealCalled = false;
  let commentCalled = false;
  const { autoSealOnTransition } = createWorkflowPostFunction({
    jiraService: {
      async getIssueWithLinksAsApp() {
        return { issue: makeIssue(), remoteLinks: [] };
      },
      async postAuditCommentAsApp() {
        commentCalled = true;
      },
    },
    storageService: {
      async getProjectConfig() {
        return { frameworkId: 'SOC2_CC8_1', policy: {} };
      },
      async getIssueRecord() {
        return { evidence: [], approver: null, approvers: [], seals: [], driftEvents: [] };
      },
      async appendSeal() {
        sealCalled = true;
      },
    },
  });

  const outcome = await autoSealOnTransition({ issue: { key: 'FIN-55' } });
  assert.equal(outcome.skipped, true);
  assert.equal(outcome.reason, 'blocked');
  assert.equal(outcome.verdict, 'BLOCKED');
  assert.equal(sealCalled, false);
  assert.equal(commentCalled, false);
});
