import test from 'node:test';
import assert from 'node:assert/strict';
import { createAuditSeal, evaluateCompliance } from '../src/core/complianceEngine.js';
import { createDriftWatcher } from '../src/triggers/driftWatcher.js';

function makeIssue(descriptionText) {
  return {
    key: 'FIN-88',
    fields: {
      summary: 'Rotate ePHI database encryption keys',
      description: descriptionText,
      priority: { name: 'High' },
      labels: ['ephi', 'security'],
      assignee: { accountId: 'dev-1', displayName: 'Alice Dev' },
      issuelinks: [],
      comment: { comments: [] },
      project: { key: 'FIN' },
    },
  };
}

test('driftWatcher skips unsealed issues without fetching Jira', async () => {
  let jiraCalled = false;
  const watcher = createDriftWatcher({
    jiraService: {
      async getIssueWithLinksAsApp() {
        jiraCalled = true;
        return { issue: makeIssue('x'), remoteLinks: [] };
      },
    },
    storageService: {
      async getIssueRecord() {
        return { evidence: [], approver: null, seals: [], driftEvents: [] };
      },
    },
  });

  const res = await watcher.handleIssueUpdated({ issue: { key: 'FIN-88' } });
  assert.equal(res.skipped, true);
  assert.equal(res.reason, 'unsealed');
  assert.equal(jiraCalled, false);
});

test('driftWatcher detects post-seal Jira issue edits and records driftEvent', async () => {
  const originalIssue = makeIssue(
    'Rotates KMS envelope keys with automated rollback script and zero downtime.'
  );
  const baseRecord = {
    evidence: [{ id: 'e1', type: 'SECURITY_SCAN', summary: 'Clean' }],
    approver: { accountId: 'peer-2', displayName: 'Peer', signedAt: '2026-12-05T10:00:00Z' },
    seals: [],
    driftEvents: [],
  };

  const preSeal = evaluateCompliance({ issue: originalIssue, storedRecord: baseRecord });
  const seal = createAuditSeal({
    evaluation: preSeal,
    evidence: baseRecord.evidence,
    approver: baseRecord.approver,
    previousHash: 'GENESIS',
    sealedBy: 'Peer',
  });
  baseRecord.seals.push(seal);

  const recordedDrift = [];
  const editedIssue = makeIssue('Shortened scope with no plan');

  const watcher = createDriftWatcher({
    jiraService: {
      async getIssueWithLinksAsApp() {
        return { issue: editedIssue, remoteLinks: [] };
      },
    },
    storageService: {
      async getProjectConfig() {
        return { frameworkId: 'SOC2_CC8_1' };
      },
      async getIssueRecord() {
        return baseRecord;
      },
      async appendDriftEvent(issueKey, driftEvent) {
        recordedDrift.push({ issueKey, driftEvent });
      },
    },
  });

  const res = await watcher.handleIssueUpdated({
    issue: { key: 'FIN-88' },
    atlassianId: 'acc-editor',
  });

  assert.equal(res.drifted, true);
  assert.equal(recordedDrift.length, 1);
  assert.equal(recordedDrift[0].issueKey, 'FIN-88');
  assert.equal(recordedDrift[0].driftEvent.previousSealHash, seal.hash);
  assert.equal(recordedDrift[0].driftEvent.currentVerdict, 'BLOCKED');
});

test('driftWatcher resolves canonical issue.key when event payload only includes issue.id', async () => {
  const originalIssue = makeIssue(
    'Rotates KMS envelope keys with automated rollback script and zero downtime.'
  );
  const baseRecord = {
    evidence: [{ id: 'e1', type: 'SECURITY_SCAN', summary: 'Clean' }],
    approver: { accountId: 'peer-2', displayName: 'Peer', signedAt: '2026-12-05T10:00:00Z' },
    seals: [],
    driftEvents: [],
  };
  const preSeal = evaluateCompliance({ issue: originalIssue, storedRecord: baseRecord });
  baseRecord.seals.push(
    createAuditSeal({
      evaluation: preSeal,
      evidence: baseRecord.evidence,
      approver: baseRecord.approver,
      previousHash: 'GENESIS',
      sealedBy: 'Peer',
    })
  );

  const editedIssue = makeIssue('Shortened');
  const recordedDrift = [];
  const watcher = createDriftWatcher({
    jiraService: {
      async getIssueWithLinksAsApp(idOrKey) {
        assert.equal(idOrKey, '10088');
        return { issue: editedIssue, remoteLinks: [] };
      },
    },
    storageService: {
      async getProjectConfig() {
        return { frameworkId: 'SOC2_CC8_1', policy: {} };
      },
      async getIssueRecord(key) {
        return key === 'FIN-88'
          ? baseRecord
          : { evidence: [], approver: null, seals: [], driftEvents: [] };
      },
      async appendDriftEvent(issueKey, driftEvent) {
        recordedDrift.push({ issueKey, driftEvent });
      },
    },
  });

  const res = await watcher.handleIssueUpdated({ issue: { id: '10088' } });
  assert.equal(res.drifted, true);
  assert.equal(recordedDrift.length, 1);
  assert.equal(recordedDrift[0].issueKey, 'FIN-88');
});
