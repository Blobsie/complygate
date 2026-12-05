import test from 'node:test';
import assert from 'node:assert/strict';
import { createWaiverMonitor } from '../src/triggers/waiverMonitor.js';

function makeIssue(key = 'FIN-99') {
  return {
    key,
    fields: {
      summary: 'Emergency payment retry hotfix',
      description: 'Short description.',
      priority: { name: 'High' },
      labels: ['payment'],
      issuelinks: [],
      comment: { comments: [] },
      project: { key: 'FIN' },
    },
  };
}

test('waiverMonitor detects expired waivers, syncs JQL property, posts 1 idempotent ADF comment, and ignores active waivers', async () => {
  const index = [
    {
      issueKey: 'FIN-99',
      projectKey: 'FIN',
      waiverId: 'w-expired',
      expiresAt: '2026-01-01T00:00:00Z',
    },
    {
      issueKey: 'FIN-100',
      projectKey: 'FIN',
      waiverId: 'w-active',
      expiresAt: new Date(Date.now() + 24 * 3600 * 1000).toISOString(),
    },
  ];

  const records = new Map([
    [
      'FIN-99',
      {
        evidence: [],
        approvers: [],
        seals: [],
        waiver: {
          id: 'w-expired',
          reason: 'P0 emergency database hotfix authorized for immediate recovery.',
          incidentRef: 'INC-99',
          ttlHours: 24,
          grantedByAccountId: 'admin-1',
          grantedByName: 'SecOps Admin',
          grantedAt: '2025-12-31T00:00:00Z',
          expiresAt: '2026-01-01T00:00:00Z',
          expiredNotifiedAt: null,
        },
      },
    ],
  ]);

  const syncedProps = [];
  const postedComments = [];

  const { monitorExpiredWaivers } = createWaiverMonitor({
    jiraService: {
      async getIssueWithLinksAsApp(key) {
        return { issue: makeIssue(key), remoteLinks: [] };
      },
      async syncIssueComplianceProperty(key, evaluation, opts) {
        syncedProps.push({ key, verdict: evaluation.verdict, asApp: opts.asApp });
        return { synced: true };
      },
      async postAuditCommentAsApp(key, adf) {
        postedComments.push({ key, adf });
        return { id: 'c-1' };
      },
    },
    storageService: {
      async getActiveWaiverIndex() {
        return index.slice();
      },
      async getIssueRecord(key) {
        return records.get(key) || { evidence: [], approvers: [], seals: [] };
      },
      async getProjectConfig() {
        return { frameworkId: 'SOC2_CC8_1', policy: {} };
      },
      async markWaiverExpiryNotified(key, waiverId) {
        const rec = records.get(key);
        if (rec?.waiver?.id === waiverId) {
          rec.waiver.expiredNotifiedAt = new Date().toISOString();
        }
        const idx = index.findIndex((i) => i.issueKey === key);
        if (idx >= 0) index.splice(idx, 1);
      },
    },
  });

  const firstRun = await monitorExpiredWaivers();
  assert.equal(firstRun.checked, 2);
  assert.equal(firstRun.expiredCount, 1);
  assert.deepEqual(firstRun.notifiedIssues, ['FIN-99']);
  assert.equal(syncedProps.length, 1);
  assert.equal(syncedProps[0].verdict, 'BLOCKED');
  assert.equal(syncedProps[0].asApp, true);
  assert.equal(postedComments.length, 1);
  assert.equal(index.length, 1);
  assert.equal(index[0].issueKey, 'FIN-100');

  // Second run has nothing left due
  const secondRun = await monitorExpiredWaivers();
  assert.equal(secondRun.expiredCount, 0);
  assert.equal(postedComments.length, 1);
});
