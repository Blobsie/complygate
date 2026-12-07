import test from 'node:test';
import assert from 'node:assert/strict';
import { createWorkflowValidator } from '../src/triggers/workflowValidator.js';

function makeIssue(overrides = {}) {
  return {
    key: 'FIN-77',
    fields: {
      summary: 'Enable ACH payout batching for enterprise merchants',
      description:
        'Adds batched ACH payout scheduler with idempotency keys and feature-flag rollback.',
      priority: { name: 'High' },
      labels: ['payment', 'production'],
      assignee: { accountId: 'dev-1', displayName: 'Alice Dev' },
      reporter: { accountId: 'pm-1', displayName: 'Bob PM' },
      issuelinks: [],
      comment: { comments: [] },
      project: { key: 'FIN' },
      ...overrides,
    },
  };
}

test('workflowValidator blocks Jira transition when issue verdict is BLOCKED or SoD violated', async () => {
  const storageService = {
    async getProjectConfig() {
      return { frameworkId: 'SOC2_CC8_1' };
    },
    async getIssueRecord() {
      return {
        evidence: [{ id: 'e1', type: 'CI_TEST', summary: 'Passed' }],
        approver: { accountId: 'dev-1', displayName: 'Alice Dev', signedAt: '2026-12-05T10:00:00Z' },
        seals: [],
      };
    },
  };

  const jiraService = {
    async getIssueWithLinksAsApp() {
      return { issue: makeIssue(), remoteLinks: [] };
    },
  };

  const { validateReleaseTransition } = createWorkflowValidator({ jiraService, storageService });
  const outcome = await validateReleaseTransition({ issue: { key: 'FIN-77' } });

  assert.equal(outcome.result, false);
  assert.match(outcome.errorMessage, /ComplyGate BLOCKED/);
  assert.match(outcome.errorMessage, /Separation of Duties/);
});

test('workflowValidator allows transition when all critical controls pass', async () => {
  const storageService = {
    async getProjectConfig() {
      return { frameworkId: 'SOC2_CC8_1' };
    },
    async getIssueRecord() {
      return {
        evidence: [{ id: 'e1', type: 'CI_TEST', summary: 'All 120 tests green' }],
        approver: { accountId: 'peer-2', displayName: 'Dana Peer', signedAt: '2026-12-05T10:00:00Z' },
        seals: [],
      };
    },
  };

  const jiraService = {
    async getIssueWithLinksAsApp() {
      return { issue: makeIssue(), remoteLinks: [] };
    },
  };

  const { validateReleaseTransition } = createWorkflowValidator({ jiraService, storageService });
  const outcome = await validateReleaseTransition({ issue: { key: 'FIN-77' } });

  assert.deepEqual(outcome, { result: true });
});

test('workflowValidator enforces requireSealBeforeDone and strictWorkflowGate policies', async () => {
  const storageService = {
    async getProjectConfig() {
      return {
        frameworkId: 'SOC2_CC8_1',
        policy: {
          minPassingScore: 85,
          requireSealBeforeDone: true,
          strictWorkflowGate: true,
        },
      };
    },
    async getIssueRecord() {
      return {
        evidence: [{ id: 'e1', type: 'CI_TEST', summary: 'All 120 tests green' }],
        approver: { accountId: 'peer-2', displayName: 'Dana Peer', signedAt: '2026-12-05T10:00:00Z' },
        seals: [],
      };
    },
  };

  const jiraService = {
    async getIssueWithLinksAsApp() {
      return { issue: makeIssue(), remoteLinks: [] };
    },
  };

  const { validateReleaseTransition } = createWorkflowValidator({ jiraService, storageService });
  const blockedUnsealed = await validateReleaseTransition({ issue: { key: 'FIN-77' } });
  assert.equal(blockedUnsealed.result, false);
  assert.match(blockedUnsealed.errorMessage, /SEAL REQUIRED/);
});

test('workflowValidator fails closed when Jira API or storage throws an unexpected error', async () => {
  const { validateReleaseTransition } = createWorkflowValidator({
    jiraService: {
      async getIssueWithLinksAsApp() {
        throw new Error('Jira 503 Service Unavailable');
      },
    },
    storageService: {},
  });

  const outcome = await validateReleaseTransition({ issue: { key: 'FIN-77' } });
  assert.equal(outcome.result, false);
  assert.match(outcome.errorMessage, /fail-closed/i);
});

test('workflowValidator permits active WAIVED tickets under strictWorkflowGate but enforces expiry and requireSealBeforeDone', async () => {
  const activeExpiresAt = new Date(Date.now() + 24 * 3600 * 1000).toISOString();
  const expiredAt = '2026-01-01T00:00:00Z';
  let currentWaiver = {
    id: 'w-val-1',
    reason: 'P0 outage hotfix authorized by SecOps with 24h follow-up review.',
    incidentRef: 'INC-101',
    ttlHours: 24,
    grantedByAccountId: 'admin-2',
    grantedByName: 'SecOps Admin',
    grantedAt: new Date(Date.now() - 3600 * 1000).toISOString(),
    expiresAt: activeExpiresAt,
  };
  let requireSeal = false;

  const { validateReleaseTransition } = createWorkflowValidator({
    jiraService: {
      async getIssueWithLinksAsApp() {
        return { issue: makeIssue(), remoteLinks: [] };
      },
    },
    storageService: {
      async getProjectConfig() {
        return {
          frameworkId: 'SOC2_CC8_1',
          policy: {
            minPassingScore: 85,
            strictWorkflowGate: true,
            requireSealBeforeDone: requireSeal,
          },
        };
      },
      async getIssueRecord() {
        return {
          evidence: [],
          approvers: [],
          seals: [],
          waiver: currentWaiver,
        };
      },
    },
  });

  const allowed = await validateReleaseTransition({ issue: { key: 'FIN-77' } });
  assert.deepEqual(allowed, { result: true });

  requireSeal = true;
  const blockedUnsealedWaiver = await validateReleaseTransition({ issue: { key: 'FIN-77' } });
  assert.equal(blockedUnsealedWaiver.result, false);
  assert.match(blockedUnsealedWaiver.errorMessage, /SEAL REQUIRED/);

  requireSeal = false;
  currentWaiver = { ...currentWaiver, expiresAt: expiredAt };
  const blockedExpired = await validateReleaseTransition({ issue: { key: 'FIN-77' } });
  assert.equal(blockedExpired.result, false);
  assert.match(blockedExpired.errorMessage, /Emergency waiver expired/);
});

test('workflowValidator caps missing controls summary to 3 items in Jira transition error', async () => {
  const { validateReleaseTransition } = createWorkflowValidator({
    jiraService: {
      async getIssueWithLinksAsApp() {
        return {
          issue: makeIssue({
            description: 'Short update without rollback.',
            labels: ['payment', 'production', 'ephi'],
          }),
          remoteLinks: [],
        };
      },
    },
    storageService: {
      async getProjectConfig() {
        return {
          frameworkId: 'HIPAA_CHANGE',
          policy: { minPassingScore: 90, requireDualSignOffOnCritical: true },
        };
      },
      async getIssueRecord() {
        return { evidence: [], approvers: [], seals: [] };
      },
    },
  });

  const outcome = await validateReleaseTransition({ issue: { key: 'FIN-77' } });
  assert.equal(outcome.result, false);
  assert.match(outcome.errorMessage, /ComplyGate BLOCKED/);
  assert.match(outcome.errorMessage, /\(\+\d+ more\)/);
});
