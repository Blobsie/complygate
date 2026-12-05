import test from 'node:test';
import assert from 'node:assert/strict';
import { createRovoActions } from '../src/actions/rovoActions.js';

function createFakeServices() {
  const projectConfigs = new Map();
  const issueRecords = new Map();
  const postedComments = [];

  const issuesDb = {
    'FIN-1': {
      key: 'FIN-1',
      fields: {
        summary: 'Implement payment webhook HMAC verification',
        description:
          'Verifies Stripe webhook signatures on the payment gateway. Includes feature flag rollback.',
        priority: { name: 'High' },
        labels: ['payment', 'soc2'],
        status: { name: 'In Review' },
        assignee: { accountId: 'dev-1', displayName: 'Dev One' },
        reporter: { accountId: 'pm-1', displayName: 'PM One' },
        issuelinks: [],
        comment: { comments: [] },
        project: { key: 'FIN' },
      },
    },
    'FIN-2': {
      key: 'FIN-2',
      fields: {
        summary: 'Short ticket',
        description: 'Needs work',
        priority: { name: 'Highest' },
        labels: ['phi'],
        status: { name: 'To Do' },
        assignee: { accountId: 'dev-2', displayName: 'Dev Two' },
        issuelinks: [],
        comment: { comments: [] },
        project: { key: 'FIN' },
      },
    },
  };

  const storageService = {
    async getProjectConfig(projectKey) {
      return projectConfigs.get(projectKey) || { frameworkId: 'SOC2_CC8_1' };
    },
    async getIssueRecord(issueKey) {
      return (
        issueRecords.get(issueKey) || {
          evidence: [],
          approver: null,
          seals: [],
          riskOverride: null,
        }
      );
    },
    async appendEvidence(issueKey, entry) {
      const rec = await this.getIssueRecord(issueKey);
      const nextEntry = { id: `ev-${rec.evidence.length + 1}`, ...entry };
      const nextRec = { ...rec, evidence: [...rec.evidence, nextEntry] };
      issueRecords.set(issueKey, nextRec);
      return { entry: nextEntry, record: nextRec };
    },
    async appendSeal(issueKey, seal) {
      const rec = await this.getIssueRecord(issueKey);
      const nextRec = { ...rec, seals: [...rec.seals, seal] };
      issueRecords.set(issueKey, nextRec);
      return nextRec;
    },
  };

  const jiraService = {
    async getCurrentUser() {
      return { accountId: 'auditor-bot', displayName: 'ComplyGate Tester' };
    },
    async getIssueWithLinks(issueKey) {
      const issue = issuesDb[issueKey];
      if (!issue) throw new Error(`Unknown issue ${issueKey}`);
      return { issue, remoteLinks: [] };
    },
    async searchProjectIssues() {
      return Object.values(issuesDb);
    },
    async postAuditComment(issueKey, adfBody) {
      postedComments.push({ issueKey, adfBody });
      return { id: `c-${postedComments.length}` };
    },
  };

  return {
    actions: createRovoActions({ jiraService, storageService }),
    issueRecords,
    postedComments,
  };
}

test('recordComplianceEvidence + evaluateChangeGate + generateAuditPack blocks BLOCKED sealing, enforces project framework, and is idempotent', async () => {
  const { actions, issueRecords, postedComments } = createFakeServices();

  const initial = await actions.evaluateChangeGate({ inputs: { issueKey: 'FIN-1' } });
  assert.equal(initial.ok, true);
  assert.equal(initial.verdict, 'BLOCKED'); // HIGH risk missing verification + SoD

  const recorded = await actions.recordComplianceEvidence({
    issueKey: 'FIN-1',
    evidenceType: 'CI_TEST',
    summary: 'Passed 95 payment signature tests',
    referenceUrl: 'https://github.com/org/repo/actions/runs/55',
    source: 'MCP_AGENT',
  });
  assert.equal(recorded.ok, true);
  assert.equal(recorded.recordedEvidence.type, 'CI_TEST');
  assert.ok(recorded.score > initial.score);

  // Sealing while still BLOCKED (missing SoD peer approval) must fail
  const blockedSeal = await actions.generateAuditPack({ issueKey: 'FIN-1', postToJira: true });
  assert.equal(blockedSeal.ok, false);
  assert.equal(postedComments.length, 0);

  // Add independent peer approval, then seal (caller frameworkId override is ignored)
  const currentRec = issueRecords.get('FIN-1');
  issueRecords.set('FIN-1', {
    ...currentRec,
    approver: { accountId: 'peer-2', displayName: 'Peer Two', signedAt: '2026-12-05T10:05:00Z' },
    approvers: [
      { accountId: 'peer-2', displayName: 'Peer Two', signedAt: '2026-12-05T10:05:00Z' },
    ],
  });

  const audit = await actions.generateAuditPack({
    issueKey: 'FIN-1',
    frameworkId: 'ISO27001_A832',
    postToJira: true,
  });
  assert.equal(audit.ok, true);
  assert.equal(audit.commentPosted, true);
  assert.equal(audit.seal.frameworkId, 'SOC2_CC8_1');
  assert.equal(postedComments.length, 1);
  assert.match(audit.seal.hash, /^[a-f0-9]{64}$/);
  assert.match(audit.auditPackMarkdown, /FIN-1/);

  // Repeat seal with unchanged state is idempotent (no duplicate seal or comment spam)
  const repeatAudit = await actions.generateAuditPack({ issueKey: 'FIN-1', postToJira: true });
  assert.equal(repeatAudit.ok, true);
  assert.equal(repeatAudit.alreadySealed, true);
  assert.equal(repeatAudit.commentPosted, false);
  assert.equal(postedComments.length, 1);
});

test('scanProjectCompliance aggregates project stats and sorts BLOCKED issues first', async () => {
  const { actions } = createFakeServices();
  const scan = await actions.scanProjectCompliance({ projectKey: 'FIN' });

  assert.equal(scan.ok, true);
  assert.equal(scan.totalScanned, 2);
  assert.equal(scan.blockedCount, 2);
  assert.equal(scan.issues[0].verdict, 'BLOCKED');
});

test('scanProjectCompliance uses getRemoteLinksBatch and generateAuditPack clears driftEvents', async () => {
  let clearedKey = null;
  const issueRecords = new Map([
    [
      'FIN-1',
      {
        evidence: [],
        approver: { accountId: 'peer-2', displayName: 'Peer Two', signedAt: '2026-12-05T10:00:00Z' },
        seals: [],
        driftEvents: [{ detectedAt: '2026-12-05T10:05:00Z', actor: 'dev-1' }],
        riskOverride: null,
      },
    ],
  ]);

  const issue = {
    key: 'FIN-1',
    fields: {
      summary: 'Update payment settlement retry policy',
      description:
        'Adds exponential backoff with feature flag rollback for payment settlement worker.',
      priority: { name: 'High' },
      labels: ['payment'],
      assignee: { accountId: 'dev-1', displayName: 'Dev One' },
      issuelinks: [],
      comment: { comments: [] },
      project: { key: 'FIN' },
    },
  };

  const actions = createRovoActions({
    jiraService: {
      async getCurrentUser() {
        return { accountId: 'auditor-bot', displayName: 'ComplyGate Tester' };
      },
      async getIssueWithLinks() {
        return {
          issue,
          remoteLinks: [
            { id: 'rl-1', object: { title: 'GitHub PR #42', url: 'https://github.com/org/repo/pull/42' } },
          ],
        };
      },
      async searchProjectIssues() {
        return [issue];
      },
      async getRemoteLinksBatch(keys) {
        return new Map(
          keys.map((k) => [
            k,
            [{ id: 'rl-1', object: { title: 'GitHub PR #42', url: 'https://github.com/org/repo/pull/42' } }],
          ])
        );
      },
      async postAuditComment() {
        return { id: 'c-1' };
      },
    },
    storageService: {
      async getProjectConfig() {
        return { frameworkId: 'SOC2_CC8_1' };
      },
      async getIssueRecord(key) {
        return issueRecords.get(key);
      },
      async appendSeal(key, seal) {
        const rec = issueRecords.get(key);
        const next = { ...rec, seals: [...rec.seals, seal] };
        issueRecords.set(key, next);
        return next;
      },
      async clearDriftEvents(key) {
        clearedKey = key;
        const rec = issueRecords.get(key);
        const next = { ...rec, driftEvents: [] };
        issueRecords.set(key, next);
        return next;
      },
    },
  });

  const scan = await actions.scanProjectCompliance({ projectKey: 'FIN' });
  assert.equal(scan.readyCount, 1);
  assert.equal(scan.issues[0].verdict, 'READY_TO_SHIP');

  const audit = await actions.generateAuditPack({ issueKey: 'FIN-1', postToJira: true });
  assert.equal(audit.ok, true);
  assert.equal(clearedKey, 'FIN-1');
  assert.equal(issueRecords.get('FIN-1').driftEvents.length, 0);

  const verified = await actions.verifyAuditTrail({ issueKey: 'FIN-1' });
  assert.equal(verified.ok, true);
  assert.equal(verified.integrityStatus, 'VERIFIED');
  assert.equal(verified.chainValid, true);
  assert.equal(verified.sealCount, 1);

  // Tampering with stored seal triggers TAMPERED status
  issueRecords.get('FIN-1').seals[0].score = 12;
  const tampered = await actions.verifyAuditTrail({ issueKey: 'FIN-1' });
  assert.equal(tampered.integrityStatus, 'TAMPERED');
  assert.equal(tampered.chainValid, false);
  assert.equal(tampered.brokenIndex, 0);

  const plan = await actions.draftRemediationPlan({ issueKey: 'FIN-1' });
  assert.equal(plan.ok, true);
  assert.equal(plan.issueKey, 'FIN-1');
  assert.equal(plan.verdict, 'READY_TO_SHIP');
});

test('recordComplianceEvidence rejects unknown Jira issue before writing KVS, and scanProjectCompliance uses getIssueRecordsBatch', async () => {
  let appendCalled = false;
  let batchCalled = false;
  const actions = createRovoActions({
    jiraService: {
      async getIssueWithLinks() {
        throw new Error('404 Not Found');
      },
      async searchProjectIssues() {
        return [
          {
            key: 'FIN-1',
            fields: {
              summary: 'Payment check',
              description: 'Detailed scope with rollback runbook for payment settlement.',
              priority: { name: 'Medium' },
              labels: [],
              issuelinks: [],
              comment: { comments: [] },
              project: { key: 'FIN' },
            },
          },
        ];
      },
    },
    storageService: {
      async getProjectConfig() {
        return { frameworkId: 'SOC2_CC8_1', policy: {} };
      },
      async appendEvidence() {
        appendCalled = true;
      },
      async getIssueRecordsBatch(keys) {
        batchCalled = true;
        return new Map(
          keys.map((k) => [
            k,
            {
              evidence: [{ id: 'e1', type: 'CI_TEST', summary: 'Passed' }],
              approver: { accountId: 'peer-2', displayName: 'Peer', signedAt: '2026-12-05T10:00:00Z' },
              seals: [],
            },
          ])
        );
      },
    },
  });

  const failRec = await actions.recordComplianceEvidence({
    issueKey: 'FIN-9999',
    evidenceType: 'CI_TEST',
    summary: 'Should not persist',
  });
  assert.equal(failRec.ok, false);
  assert.equal(appendCalled, false);

  const scan = await actions.scanProjectCompliance({ projectKey: 'FIN' });
  assert.equal(batchCalled, true);
  assert.equal(scan.readyCount, 1);

  const badUrlRec = await actions.recordComplianceEvidence({
    issueKey: 'FIN-1',
    evidenceType: 'CI_TEST',
    summary: 'Passed',
    referenceUrl: 'javascript:alert(1)',
  });
  assert.equal(badUrlRec.ok, false);
  assert.match(badUrlRec.error, /http:\/\/ or https:\/\//);
  assert.equal(appendCalled, false);

  // All remaining Rovo actions return { ok: false, error } cleanly on errors instead of throwing
  const evalFail = await actions.evaluateChangeGate({ issueKey: 'FIN-404' });
  assert.equal(evalFail.ok, false);
  const scanFail = await actions.scanProjectCompliance({ projectKey: 'FIN" OR 1=1' });
  assert.equal(scanFail.ok, false);
  assert.match(scanFail.error, /Invalid Jira projectKey/);
  const genFail = await actions.generateAuditPack({ issueKey: 'FIN-404' });
  assert.equal(genFail.ok, false);
  const verifyFail = await actions.verifyAuditTrail({ issueKey: 'FIN-404' });
  assert.equal(verifyFail.ok, false);

  const planFail = await actions.draftRemediationPlan({ issueKey: 'FIN-404' });
  assert.equal(planFail.ok, false);
});
