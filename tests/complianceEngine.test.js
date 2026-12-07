import test from 'node:test';
import assert from 'node:assert/strict';
import {
  FRAMEWORKS,
  applySignOffToRecord,
  buildAuditPackAdf,
  buildAuditPackMarkdown,
  buildProjectAuditJson,
  buildProjectCsvReport,
  buildProjectReleaseMarkdown,
  buildRemediationPlan,
  computeProjectAnalytics,
  createAuditSeal,
  deriveProjectKeyFromIssue,
  evaluateAllFrameworks,
  evaluateCompliance,
  extractPlainText,
  inferRiskLevel,
  sanitizeEvidenceInput,
  sanitizeWaiverInput,
  validateProjectKey,
  verifySealChain,
} from '../src/core/complianceEngine.js';

function makeIssue(overrides = {}) {
  return {
    key: 'FIN-42',
    fields: {
      summary: 'Update payment ledger encryption and settlement worker',
      description: {
        type: 'doc',
        version: 1,
        content: [
          {
            type: 'paragraph',
            content: [
              {
                type: 'text',
                text: 'Migrates payment settlement ledger to AES-256-GCM envelope encryption. Includes automated feature flag rollback procedure.',
              },
            ],
          },
        ],
      },
      priority: { name: 'High' },
      labels: ['production', 'soc2'],
      assignee: { accountId: 'acc-author', displayName: 'Alice Author' },
      reporter: { accountId: 'acc-pm', displayName: 'Bob PM' },
      issuelinks: [],
      comment: { comments: [] },
      project: { key: 'FIN' },
      ...overrides,
    },
  };
}

test('extractPlainText handles ADF and plain strings safely', () => {
  const adf = {
    type: 'doc',
    content: [{ type: 'paragraph', content: [{ type: 'text', text: 'Hello' }, { type: 'text', text: 'World' }] }],
  };
  assert.equal(extractPlainText(adf), 'Hello World');
  assert.equal(extractPlainText('  plain text  '), 'plain text');
  assert.equal(extractPlainText(null), '');
});

test('inferRiskLevel classifies regulated payment/ePHI changes as HIGH or CRITICAL', () => {
  const issue = makeIssue();
  assert.equal(inferRiskLevel(issue), 'CRITICAL'); // >=3 keywords: payment, ledger, encryption, production, soc2
  assert.equal(inferRiskLevel(issue, 'LOW'), 'LOW');

  const lowIssue = makeIssue({
    summary: 'Fix typo in internal README',
    description: 'Simple documentation typo fix.',
    priority: { name: 'Low' },
    labels: [],
  });
  assert.equal(inferRiskLevel(lowIssue), 'LOW');
});

test('evaluateCompliance blocks Separation of Duties self-approval', () => {
  const issue = makeIssue();
  const storedRecord = {
    evidence: [
      { id: 'e1', type: 'CI_TEST', summary: 'All tests passed', source: 'MCP_AGENT' },
    ],
    approver: {
      accountId: 'acc-author',
      displayName: 'Alice Author',
      signedAt: '2026-12-05T10:00:00Z',
    },
    seals: [],
  };

  const result = evaluateCompliance({ issue, remoteLinks: [], storedRecord });
  assert.equal(result.sodViolation, true);
  assert.equal(result.verdict, 'BLOCKED');
  const sodControl = result.controls.find((c) => c.id === 'separation_of_duties');
  assert.equal(sodControl.passed, false);
});

test('evaluateCompliance blocks unresolved Jira blockers', () => {
  const issue = makeIssue({
    issuelinks: [
      {
        type: { inward: 'is blocked by' },
        inwardIssue: {
          key: 'FIN-10',
          fields: {
            summary: 'Provision KMS key',
            status: { name: 'In Progress', statusCategory: { key: 'indeterminate' } },
          },
        },
      },
    ],
  });

  const result = evaluateCompliance({ issue, remoteLinks: [], storedRecord: {} });
  assert.equal(result.verdict, 'BLOCKED');
  assert.equal(result.openBlockers.length, 1);
  assert.equal(result.openBlockers[0].key, 'FIN-10');
});

test('evaluateCompliance reaches 100 READY_TO_SHIP after peer sign-off and SHA-256 seal, then flags stale seal on new evidence', () => {
  const issue = makeIssue();
  const storedRecord = {
    evidence: [
      { id: 'e1', type: 'CI_TEST', summary: 'Unit + integration tests passed', source: 'MCP_AGENT' },
      { id: 'e1b', type: 'SECURITY_SCAN', summary: 'SAST encryption & ePHI scan clean', source: 'MCP_AGENT' },
    ],
    approver: {
      accountId: 'acc-peer',
      displayName: 'Charlie Reviewer',
      signedAt: '2026-12-05T10:05:00Z',
    },
    seals: [],
  };

  const preSeal = evaluateCompliance({
    issue,
    remoteLinks: [],
    storedRecord,
    frameworkId: FRAMEWORKS.HIPAA_CHANGE.id,
  });
  assert.equal(preSeal.score, 90);
  assert.equal(preSeal.verdict, 'READY_TO_SHIP');

  const seal1 = createAuditSeal({
    evaluation: preSeal,
    evidence: storedRecord.evidence,
    approver: storedRecord.approver,
    previousHash: 'GENESIS',
    sealedBy: 'Charlie Reviewer',
    sealedAt: '2026-12-05T10:06:00Z',
  });
  assert.equal(seal1.score, 100);
  assert.equal(seal1.verdict, 'READY_TO_SHIP');

  storedRecord.seals.push(seal1);
  const sealed = evaluateCompliance({
    issue,
    remoteLinks: [],
    storedRecord,
    frameworkId: FRAMEWORKS.HIPAA_CHANGE.id,
  });
  assert.equal(sealed.score, 100);
  assert.equal(sealed.verdict, 'READY_TO_SHIP');

  // Adding new evidence invalidates previous seal freshness
  storedRecord.evidence.push({
    id: 'e2',
    type: 'SECURITY_SCAN',
    summary: 'Added post-seal scan',
    source: 'UI',
  });
  const afterNewEvidence = evaluateCompliance({
    issue,
    remoteLinks: [],
    storedRecord,
    frameworkId: FRAMEWORKS.HIPAA_CHANGE.id,
  });
  assert.equal(afterNewEvidence.score, 90);
});

test('verifySealChain detects tampering and validates chained seals', () => {
  const issue = makeIssue();
  const storedRecord = {
    evidence: [{ id: 'e1', type: 'CI_TEST', summary: 'Passed' }],
    approver: { accountId: 'acc-peer', displayName: 'Peer', signedAt: '2026-12-05T10:00:00Z' },
    seals: [],
  };
  const eval1 = evaluateCompliance({ issue, storedRecord });
  const seal1 = createAuditSeal({
    evaluation: eval1,
    evidence: storedRecord.evidence,
    approver: storedRecord.approver,
    previousHash: 'GENESIS',
    sealedBy: 'Peer',
    sealedAt: '2026-12-05T10:01:00Z',
  });
  const seal2 = createAuditSeal({
    evaluation: eval1,
    evidence: storedRecord.evidence,
    approver: storedRecord.approver,
    previousHash: seal1.hash,
    sealedBy: 'Peer',
    sealedAt: '2026-12-05T10:02:00Z',
  });

  assert.deepEqual(verifySealChain([seal1, seal2]), {
    valid: true,
    count: 2,
    brokenIndex: -1,
  });

  const tampered = [{ ...seal1, score: 50 }, seal2];
  const verifyResult = verifySealChain(tampered);
  assert.equal(verifyResult.valid, false);
  assert.equal(verifyResult.brokenIndex, 0);
});

test('buildAuditPackMarkdown and buildAuditPackAdf produce valid structured output', () => {
  const issue = makeIssue();
  const storedRecord = {
    evidence: [{ id: 'e1', type: 'CI_TEST', summary: 'CI green', source: 'MCP_AGENT' }],
    approver: { accountId: 'acc-peer', displayName: 'Peer', signedAt: '2026-12-05T10:00:00Z' },
    seals: [],
  };
  const evaluation = evaluateCompliance({ issue, storedRecord });
  const md = buildAuditPackMarkdown(evaluation, storedRecord);
  const adf = buildAuditPackAdf(evaluation, storedRecord);

  assert.match(md, /ComplyGate Auditor Evidence Pack — FIN-42/);
  assert.match(md, /CI_TEST/);
  assert.equal(adf.type, 'doc');
  assert.equal(adf.version, 1);
  assert.ok(Array.isArray(adf.content) && adf.content.length >= 5);
});

test('HIPAA_CHANGE requires security scan or ePHI safeguard note even when CI_TEST exists', () => {
  const plainBillingIssue = makeIssue({
    summary: 'Update billing invoice PDF layout',
    description: 'Adjusts footer padding on billing invoice exports with automated rollback flag.',
    labels: ['billing'],
  });
  const storedRecord = {
    evidence: [{ id: 'e1', type: 'CI_TEST', summary: 'Unit tests passed' }],
    approver: { accountId: 'acc-peer', displayName: 'Peer', signedAt: '2026-12-05T10:00:00Z' },
    seals: [],
  };

  const soc2Eval = evaluateCompliance({
    issue: plainBillingIssue,
    storedRecord,
    frameworkId: FRAMEWORKS.SOC2_CC8_1.id,
  });
  assert.equal(soc2Eval.verdict, 'READY_TO_SHIP');

  const hipaaEval = evaluateCompliance({
    issue: plainBillingIssue,
    storedRecord,
    frameworkId: FRAMEWORKS.HIPAA_CHANGE.id,
  });
  assert.equal(hipaaEval.verdict, 'BLOCKED');
  const verCtrl = hipaaEval.controls.find((c) => c.id === 'verification_evidence');
  assert.equal(verCtrl.passed, false);
});

test('computeProjectAnalytics and buildProjectCsvReport compute chart series and RFC-4180 CSV', () => {
  const eval1 = evaluateCompliance({
    issue: makeIssue(),
    storedRecord: {
      evidence: [{ id: 'e1', type: 'CI_TEST', summary: 'Green' }],
      approver: { accountId: 'acc-peer', displayName: 'Peer', signedAt: '2026-12-05T10:00:00Z' },
      seals: [],
    },
  });
  const eval2 = evaluateCompliance({
    issue: makeIssue({ key: 'FIN-99', summary: 'Fix "quoted", edge case' }),
    storedRecord: {},
  });

  const analytics = computeProjectAnalytics([eval1, eval2]);
  assert.equal(analytics.verdictDistribution.length, 3);
  assert.equal(analytics.verdictDistribution.find((v) => v.key === 'READY_TO_SHIP').count, 1);
  assert.equal(analytics.verdictDistribution.find((v) => v.key === 'BLOCKED').count, 1);
  assert.equal(analytics.controlPassRates.length, 6);
  assert.equal(analytics.controlPassRates.find((c) => c.control === 'Peer SoD').passRate, 50);

  const csv = buildProjectCsvReport([
    {
      issueKey: 'FIN-42',
      summary: 'Simple summary',
      riskLevel: 'CRITICAL',
      score: 90,
      verdict: 'READY_TO_SHIP',
      missingItems: [],
      latestSealHash: 'abc123',
    },
    {
      issueKey: 'FIN-99',
      summary: 'Fix "quoted", edge case',
      riskLevel: 'HIGH',
      score: 30,
      verdict: 'BLOCKED',
      missingItems: ['CI & Security', 'Peer SoD'],
      latestSealHash: null,
    },
  ]);

  assert.match(csv, /^IssueKey,Summary,RiskLevel,Score,Verdict,MissingControls,SealHash/);
  assert.match(csv, /"Fix ""quoted"", edge case"/);
  assert.match(csv, /UNSEALED/);
});

test('ISO27001_A832 enforces stricter scope (>=60 chars) and formal QA/paired verification', () => {
  const shortDescIssue = makeIssue({
    summary: 'Update billing invoice template',
    description: 'Short 48-char description with rollback steps.',
    labels: ['billing'],
  });
  const ciOnlyRecord = {
    evidence: [{ id: 'e1', type: 'CI_TEST', summary: 'Unit tests passed' }],
    approver: { accountId: 'acc-peer', displayName: 'Peer', signedAt: '2026-12-05T10:00:00Z' },
    seals: [],
  };

  const soc2Eval = evaluateCompliance({
    issue: shortDescIssue,
    storedRecord: ciOnlyRecord,
    frameworkId: FRAMEWORKS.SOC2_CC8_1.id,
  });
  assert.equal(soc2Eval.verdict, 'READY_TO_SHIP');

  const isoBlocked = evaluateCompliance({
    issue: shortDescIssue,
    storedRecord: ciOnlyRecord,
    frameworkId: FRAMEWORKS.ISO27001_A832.id,
  });
  assert.equal(isoBlocked.verdict, 'BLOCKED');
  assert.equal(isoBlocked.controls.find((c) => c.id === 'risk_classified').passed, false);
  assert.equal(isoBlocked.controls.find((c) => c.id === 'verification_evidence').passed, false);

  const longDescIssue = makeIssue({
    summary: 'Update billing invoice template',
    description:
      'Detailed change scope and impact assessment for billing invoice PDF layout with automated rollback procedure.',
    labels: ['billing'],
  });
  const qaRecord = {
    ...ciOnlyRecord,
    evidence: [
      ...ciOnlyRecord.evidence,
      { id: 'e2', type: 'QA_VERIFICATION', summary: 'Staging UAT sign-off completed' },
    ],
  };

  const isoReady = evaluateCompliance({
    issue: longDescIssue,
    storedRecord: qaRecord,
    frameworkId: FRAMEWORKS.ISO27001_A832.id,
  });
  assert.equal(isoReady.verdict, 'READY_TO_SHIP');
  assert.equal(isoReady.score, 90);
});

test('Simulated peer sign-off is tagged in Markdown and ADF Audit Packs, and creator fallback detects SoD', () => {
  const creatorIssue = makeIssue({
    assignee: null,
    reporter: null,
    creator: { accountId: 'acc-creator', displayName: 'Carol Creator' },
  });
  const sodCheck = evaluateCompliance({
    issue: creatorIssue,
    storedRecord: {
      approver: {
        accountId: 'acc-creator',
        displayName: 'Carol Creator',
        signedAt: '2026-12-05T10:00:00Z',
      },
    },
  });
  assert.equal(sodCheck.sodViolation, true);
  assert.equal(sodCheck.verdict, 'BLOCKED');

  const simRecord = {
    evidence: [{ id: 'e1', type: 'CI_TEST', summary: 'All green' }],
    approver: {
      accountId: 'complygate-demo-peer-reviewer',
      displayName: 'Demo Peer Reviewer [Judge Sandbox]',
      isSimulated: true,
      signedAt: '2026-12-05T10:00:00Z',
    },
    seals: [],
  };
  const evalSim = evaluateCompliance({ issue: makeIssue(), storedRecord: simRecord });
  const md = buildAuditPackMarkdown(evalSim, simRecord);
  const adf = buildAuditPackAdf(evalSim, simRecord);

  assert.match(md, /\[Simulated Demo Peer\]/);
  assert.match(JSON.stringify(adf), /\[Simulated Demo Peer\]/);
});

test('4-Eyes Dual Sign-Off policy requires 2 distinct non-author peers on CRITICAL changes and honors custom minPassingScore', () => {
  const criticalIssue = makeIssue(); // CRITICAL risk
  const onePeerRecord = {
    evidence: [{ id: 'e1', type: 'CI_TEST', summary: 'All green' }],
    approvers: [
      { accountId: 'peer-1', displayName: 'Peer One', signedAt: '2026-12-05T10:00:00Z' },
    ],
    seals: [],
  };

  const blockedAtOne = evaluateCompliance({
    issue: criticalIssue,
    storedRecord: onePeerRecord,
    policy: { requireDualSignOffOnCritical: true, minPassingScore: 85 },
  });
  assert.equal(blockedAtOne.verdict, 'BLOCKED');
  assert.equal(blockedAtOne.validApproverCount, 1);
  assert.equal(blockedAtOne.requiredApprovals, 2);
  assert.equal(blockedAtOne.controls.find((c) => c.id === 'separation_of_duties').passed, false);

  const twoPeersRecord = {
    ...onePeerRecord,
    approvers: [
      ...onePeerRecord.approvers,
      { accountId: 'peer-2', displayName: 'Peer Two', signedAt: '2026-12-05T10:05:00Z' },
    ],
  };

  const readyAtTwo = evaluateCompliance({
    issue: criticalIssue,
    storedRecord: twoPeersRecord,
    policy: { requireDualSignOffOnCritical: true, minPassingScore: 85 },
  });
  assert.equal(readyAtTwo.verdict, 'READY_TO_SHIP');
  assert.equal(readyAtTwo.validApproverCount, 2);
  assert.equal(readyAtTwo.score, 90);

  // If minPassingScore is 95, pre-seal score 90 is CONDITIONAL_REVIEW until sealed (100)
  const needsSealFor95 = evaluateCompliance({
    issue: criticalIssue,
    storedRecord: twoPeersRecord,
    policy: { requireDualSignOffOnCritical: true, minPassingScore: 95 },
  });
  assert.equal(needsSealFor95.verdict, 'CONDITIONAL_REVIEW');
});

test('Production Mode rejects simulated peer sign-offs, SoD recovery unblocks after peer sign-off, and CSV neutralizes formula injection', () => {
  const issue = makeIssue();
  const simRecord = {
    evidence: [{ id: 'e1', type: 'CI_TEST', summary: 'All green' }],
    approvers: [
      {
        accountId: 'complygate-demo-peer-1',
        displayName: 'Demo Security Reviewer [Judge Sandbox]',
        isSimulated: true,
        signedAt: '2026-12-05T10:00:00Z',
      },
    ],
    seals: [],
  };

  const prodEval = evaluateCompliance({
    issue,
    storedRecord: simRecord,
    policy: { sandboxModeEnabled: false },
  });
  assert.equal(prodEval.verdict, 'BLOCKED');
  assert.equal(prodEval.validApproverCount, 0);
  assert.match(
    prodEval.controls.find((c) => c.id === 'separation_of_duties').detail,
    /Production Mode/
  );

  // Author self-approval -> BLOCKED, then independent peer sign-off recovers to READY_TO_SHIP while preserving sodAttempts
  const afterSelf = applySignOffToRecord(
    { evidence: [{ id: 'e1', type: 'CI_TEST', summary: 'Green' }] },
    { accountId: 'acc-author', displayName: 'Alice Author' },
    { authorAccountId: 'acc-author', signedAt: '2026-12-05T10:00:00Z' }
  );
  assert.equal(afterSelf.sodAttempts.length, 1);
  assert.equal(evaluateCompliance({ issue, storedRecord: afterSelf }).verdict, 'BLOCKED');

  const afterPeer = applySignOffToRecord(
    afterSelf,
    { accountId: 'acc-peer', displayName: 'Dana Peer' },
    { authorAccountId: 'acc-author', signedAt: '2026-12-05T10:01:00Z' }
  );
  assert.equal(afterPeer.sodAttempts.length, 1);
  assert.equal(afterPeer.approvers.length, 1);
  assert.equal(afterPeer.approvers[0].accountId, 'acc-peer');
  const recoveredEval = evaluateCompliance({ issue, storedRecord: afterPeer });
  assert.equal(recoveredEval.sodViolation, false);
  assert.equal(recoveredEval.verdict, 'READY_TO_SHIP');

  // CWE-1236 CSV formula injection neutralization
  const formulaCsv = buildProjectCsvReport([
    {
      issueKey: 'FIN-1',
      summary: '=CMD("calc")',
      riskLevel: 'HIGH',
      score: 40,
      verdict: 'BLOCKED',
      missingItems: ['+SUM(A1:A2)'],
      latestSealHash: null,
    },
  ]);
  assert.match(formulaCsv, /'=CMD/);
  assert.match(formulaCsv, /'\+SUM/);
});

test('validateProjectKey blocks JQL injection and sanitizeEvidenceInput blocks dangerous URL schemes', () => {
  assert.equal(validateProjectKey('fin_2'), 'FIN_2');
  assert.throws(() => validateProjectKey('FIN" OR 1=1 --'), /Invalid Jira projectKey/);
  assert.throws(() => validateProjectKey('../FIN'), /Invalid Jira projectKey/);

  assert.throws(
    () =>
      sanitizeEvidenceInput({
        type: 'CI_TEST',
        summary: 'Passed',
        referenceUrl: 'javascript:alert(1)',
      }),
    /http:\/\/ or https:\/\//
  );
  assert.throws(
    () =>
      sanitizeEvidenceInput({
        type: 'CI_TEST',
        summary: 'Passed',
        referenceUrl: 'data:text/html,<script>alert(1)</script>',
      }),
    /http:\/\/ or https:\/\//
  );

  const clean = sanitizeEvidenceInput({
    type: 'CI_TEST',
    summary: 'A'.repeat(600),
    referenceUrl: 'https://github.com/org/repo/actions/runs/1',
  });
  assert.equal(clean.summary.length, 500);
  assert.equal(clean.referenceUrl, 'https://github.com/org/repo/actions/runs/1');
});

test('Fingerprint catches post-seal edits to summary, assignee, and evidence referenceUrl', () => {
  const issue = makeIssue();
  const storedRecord = {
    evidence: [
      {
        id: 'e1',
        type: 'CI_TEST',
        summary: 'All green',
        referenceUrl: 'https://github.com/org/repo/actions/runs/1',
      },
    ],
    approver: { accountId: 'acc-peer', displayName: 'Peer', signedAt: '2026-12-05T10:00:00Z' },
    seals: [],
  };

  const preSeal = evaluateCompliance({ issue, storedRecord });
  storedRecord.seals.push(
    createAuditSeal({
      evaluation: preSeal,
      evidence: storedRecord.evidence,
      approver: storedRecord.approver,
      previousHash: 'GENESIS',
      sealedBy: 'Peer',
    })
  );

  // Tampering summary triggers drift
  const summaryEdited = makeIssue({ summary: 'Disable payment fraud check in prod' });
  assert.equal(evaluateCompliance({ issue: summaryEdited, storedRecord }).driftDetected, true);

  // Changing assignee triggers drift
  const assigneeEdited = makeIssue({ assignee: { accountId: 'acc-other', displayName: 'Other' } });
  assert.equal(evaluateCompliance({ issue: assigneeEdited, storedRecord }).driftDetected, true);

  // Changing evidence referenceUrl triggers drift
  const urlEditedRecord = {
    ...storedRecord,
    evidence: [{ ...storedRecord.evidence[0], referenceUrl: 'https://evil.example/fake' }],
  };
  assert.equal(evaluateCompliance({ issue, storedRecord: urlEditedRecord }).driftDetected, true);
});

test('Negated rollback phrases fail rollback_plan and mentioning ePHI without scan fails HIPAA_CHANGE', () => {
  for (const negatedText of [
    'Changes user profile timeout settings. No rollback plan needed for this deploy.',
    'Database schema update for billing. Rollback: TBD pending ops review.',
    'Migrates legacy accounts table; cannot revert migration once applied.',
  ]) {
    const negIssue = makeIssue({
      summary: 'Update config',
      description: negatedText,
      labels: [],
    });
    const res = evaluateCompliance({ issue: negIssue, storedRecord: {} });
    assert.equal(
      res.controls.find((c) => c.id === 'rollback_plan').passed,
      false,
      `Expected rollback_plan to fail for: ${negatedText}`
    );
  }

  // Mentioning ePHI in description with only CI_TEST must NOT satisfy HIPAA 164.312
  const hipaaIssue = makeIssue({
    summary: 'Update patient ePHI export',
    description:
      'Touches patient ePHI table export endpoint and includes automated feature flag rollback.',
    labels: ['hipaa'],
  });
  const ciOnly = {
    evidence: [{ id: 'e1', type: 'CI_TEST', summary: 'Unit tests passed' }],
    approver: { accountId: 'acc-peer', displayName: 'Peer', signedAt: '2026-12-05T10:00:00Z' },
    seals: [],
  };
  const hipaaEval = evaluateCompliance({
    issue: hipaaIssue,
    storedRecord: ciOnly,
    frameworkId: FRAMEWORKS.HIPAA_CHANGE.id,
  });
  assert.equal(hipaaEval.controls.find((c) => c.id === 'verification_evidence').passed, false);
  assert.equal(hipaaEval.verdict, 'BLOCKED');

  // Pass 4 additions: underscore project keys + newly caught rollback negation phrases + valid "No downtime" phrase
  assert.equal(deriveProjectKeyFromIssue('FIN_OPS-12'), 'FIN_OPS');
  for (const extraNeg of [
    'Rollback is not possible after schema drop.',
    'Rollback not required for this static config.',
    'We do not have a rollback plan yet.',
  ]) {
    const r = evaluateCompliance({
      issue: makeIssue({ summary: 'Update', description: extraNeg, labels: [] }),
      storedRecord: {},
    });
    assert.equal(r.controls.find((c) => c.id === 'rollback_plan').passed, false);
  }
  const validNoDowntime = evaluateCompliance({
    issue: makeIssue({
      summary: 'Update',
      description: 'No downtime rollback script tested in staging environment.',
      labels: [],
    }),
    storedRecord: {},
  });
  assert.equal(validNoDowntime.controls.find((c) => c.id === 'rollback_plan').passed, true);
});

test('evaluateAllFrameworks, buildProjectReleaseMarkdown, and buildProjectAuditJson produce multi-standard comparison and audit exports', () => {
  const billingIssue = makeIssue({
    summary: 'Update billing invoice footer',
    description:
      'Adjusts billing invoice export padding with automated feature flag rollback procedure.',
    labels: ['billing'],
  });
  const storedRecord = {
    evidence: [{ id: 'e1', type: 'CI_TEST', summary: 'Unit tests green' }],
    approver: { accountId: 'acc-peer', displayName: 'Dana Peer', signedAt: '2026-12-05T10:00:00Z' },
    seals: [],
  };

  const comparison = evaluateAllFrameworks({ issue: billingIssue, storedRecord });
  assert.equal(comparison.length, 3);
  const soc2 = comparison.find((f) => f.frameworkId === 'SOC2_CC8_1');
  const hipaa = comparison.find((f) => f.frameworkId === 'HIPAA_CHANGE');
  const iso = comparison.find((f) => f.frameworkId === 'ISO27001_A832');
  assert.equal(soc2.verdict, 'READY_TO_SHIP');
  assert.equal(hipaa.verdict, 'BLOCKED');
  assert.equal(iso.verdict, 'BLOCKED');

  const rows = [
    {
      issueKey: 'FIN-42',
      summary: 'Update billing | ledger',
      riskLevel: 'HIGH',
      score: 90,
      verdict: 'READY_TO_SHIP',
      missingItems: [],
      driftDetected: false,
      latestSealHash: 'abcdef123456',
    },
  ];
  const stats = {
    total: 1,
    readyCount: 1,
    conditionalCount: 0,
    blockedCount: 0,
    averageScore: 90,
    driftAlertCount: 0,
  };

  const md = buildProjectReleaseMarkdown({
    projectKey: 'FIN',
    framework: FRAMEWORKS.SOC2_CC8_1,
    stats,
    rows,
    generatedAt: '2026-12-05T16:30:00Z',
  });
  assert.match(md, /# ComplyGate Release Sign-Off Report — FIN/);
  assert.match(md, /Update billing \\\| ledger/);
  assert.match(md, /abcdef123456/);

  const jsonStr = buildProjectAuditJson({
    projectKey: 'FIN',
    framework: FRAMEWORKS.SOC2_CC8_1,
    stats,
    rows,
    generatedAt: '2026-12-05T16:30:00Z',
  });
  const parsed = JSON.parse(jsonStr);
  assert.equal(parsed.schemaVersion, 'complygate.audit.v1');
  assert.equal(parsed.projectKey, 'FIN');
  assert.equal(parsed.issues.length, 1);
});

test('Emergency Break-Glass Waiver validates inputs, honors TTL expiry, cannot mask SoD, and drives remediation plan', () => {
  assert.throws(() => sanitizeWaiverInput({ reason: 'too short', ttlHours: 24 }), /at least 20/);
  assert.throws(
    () =>
      sanitizeWaiverInput({
        reason: 'Emergency hotfix required during production database outage.',
        ttlHours: 999,
      }),
    /Allowed durations/
  );
  const cleanWaiver = sanitizeWaiverInput({
    reason: 'P0 checkout outage mitigation approved by SRE and SecOps lead.',
    incidentRef: 'INC-9001',
    ttlHours: 24,
  });
  assert.equal(cleanWaiver.ttlHours, 24);

  const issue = makeIssue({
    description: 'Patch settlement timeout threshold.', // < 40 chars, missing rollback & evidence
  });
  const activeWaiver = {
    id: 'w-1',
    ...cleanWaiver,
    grantedByAccountId: 'admin-1',
    grantedByName: 'SecOps Admin',
    grantedAt: '2026-12-05T10:00:00Z',
    expiresAt: '2026-12-06T10:00:00Z',
    revokedAt: null,
  };

  // Active waiver grants WAIVED verdict while keeping true score transparent
  const activeEval = evaluateCompliance({
    issue,
    storedRecord: { waiver: activeWaiver },
    now: Date.parse('2026-12-05T18:00:00Z'),
  });
  assert.equal(activeEval.verdict, 'WAIVED');
  assert.equal(activeEval.rawVerdict, 'BLOCKED');
  assert.equal(activeEval.waiverActive, true);
  assert.equal(activeEval.waiverExpired, false);
  assert.ok(activeEval.score < 85);

  // Analytics includes WAIVED bucket when waived issues exist
  const analytics = computeProjectAnalytics([activeEval]);
  assert.equal(analytics.verdictDistribution.find((v) => v.key === 'WAIVED')?.count, 1);

  // Expired waiver falls back to BLOCKED automatically
  const expiredEval = evaluateCompliance({
    issue,
    storedRecord: { waiver: activeWaiver },
    now: Date.parse('2026-12-06T11:00:00Z'),
  });
  assert.equal(expiredEval.verdict, 'BLOCKED');
  assert.equal(expiredEval.waiverActive, false);
  assert.equal(expiredEval.waiverExpired, true);

  // Waiver NEVER masks SoD self-approval violation
  const sodEval = evaluateCompliance({
    issue,
    storedRecord: {
      waiver: activeWaiver,
      approver: { accountId: 'acc-author', displayName: 'Alice', signedAt: '2026-12-05T10:00:00Z' },
    },
    now: Date.parse('2026-12-05T18:00:00Z'),
  });
  assert.equal(sodEval.sodViolation, true);
  assert.equal(sodEval.verdict, 'BLOCKED');

  // Sealing under active waiver captures fingerprint & changes when waiver is revoked
  const seal = createAuditSeal({ evaluation: activeEval, sealedBy: 'SecOps Admin' });
  assert.equal(seal.verdict, 'WAIVED');
  const expiredSealedEval = evaluateCompliance({
    issue,
    storedRecord: {
      waiver: activeWaiver,
      seals: [seal],
    },
    now: Date.parse('2026-12-06T11:00:00Z'),
  });
  assert.equal(expiredSealedEval.waiverExpired, true);
  assert.equal(expiredSealedEval.driftDetected, true);
  assert.equal(expiredSealedEval.controls.find((c) => c.id === 'audit_sealed').passed, false);

  const revokedEval = evaluateCompliance({
    issue,
    storedRecord: {
      waiver: { ...activeWaiver, revokedAt: '2026-12-05T19:00:00Z', revokedBy: 'SecOps Admin' },
      seals: [seal],
    },
    now: Date.parse('2026-12-05T19:05:00Z'),
  });
  assert.equal(revokedEval.driftDetected, true);
  assert.equal(revokedEval.verdict, 'BLOCKED');

  // Remediation plan builds framework-tailored rollback runbook & MCP suggestions
  const plan = buildRemediationPlan(expiredEval);
  assert.ok(plan.prioritySteps.length > 0);
  assert.match(plan.rollbackRunbookTemplate, /Rollback & Recovery Runbook — FIN-42/);
  assert.ok(plan.mcpEvidenceCommands.some((c) => c.args.evidenceType === 'ROLLBACK_PLAN'));
});

test('ComplyGate system ADF comments do not falsely satisfy rollback or HIPAA/ISO verification controls', () => {
  const issueWithSelfComments = makeIssue({
    description: 'Migrate payment gateway configuration and update customer checkout flow.',
    comment: {
      comments: [
        {
          body: buildAuditPackAdf(
            evaluateCompliance({
              issue: makeIssue({
                description:
                  'Complete rollback plan with ePHI encryption verified and staging UAT passed.',
              }),
              storedRecord: {},
            }),
            {}
          ),
        },
        {
          body: 'ComplyGate Emergency Waiver Expired — FIN-42 rollback and HIPAA verification pending.',
        },
      ],
    },
  });

  const soc2Eval = evaluateCompliance({
    issue: issueWithSelfComments,
    storedRecord: {},
    frameworkId: 'SOC2_CC8_1',
  });
  assert.equal(soc2Eval.controls.find((c) => c.id === 'rollback_plan').passed, false);

  const hipaaEval = evaluateCompliance({
    issue: issueWithSelfComments,
    storedRecord: { evidence: [{ id: 'ci1', type: 'CI_TEST', summary: 'Unit suite green' }] },
    frameworkId: 'HIPAA_CHANGE',
  });
  assert.equal(hipaaEval.controls.find((c) => c.id === 'verification_evidence').passed, false);
});
