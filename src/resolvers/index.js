import Resolver from '@forge/resolver';
import { webTrigger } from '@forge/api';
import {
  FRAMEWORKS,
  RISK_RANK,
  buildAuditPackAdf,
  buildAuditPackMarkdown,
  buildProjectAuditJson,
  buildProjectCsvReport,
  buildProjectReleaseMarkdown,
  computeProjectAnalytics,
  createAuditSeal,
  deriveProjectKeyFromIssue,
  evaluateAllFrameworks,
  evaluateCompliance,
  inferRiskLevel,
  resolveAuthorAccountId,
  verifySealChain,
} from '../core/complianceEngine.js';
import {
  assertProjectAdmin,
  checkProjectAdmin,
  getCurrentUser,
  getIssueWithLinks,
  getRemoteLinksBatch,
  postAuditComment,
  searchProjectIssues,
  syncIssueComplianceProperty,
} from '../services/jiraService.js';
import {
  appendEvidence,
  appendSeal,
  clearDriftEvents,
  deleteEvidence,
  getIssueRecord,
  getIssueRecordsBatch,
  getProjectConfig,
  getProjectWebhookSecret,
  grantIssueWaiver,
  recordSignOff,
  resetIssueRecord,
  revokeIssueWaiver,
  revokeSignOff,
  rotateProjectWebhookSecret,
  saveIssueRecord,
  setProjectConfig,
} from '../services/storageService.js';

const resolver = new Resolver();
const VALID_RISK_OVERRIDES = new Set(['AUTO', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL']);

function extractIssueKey(req) {
  return req?.context?.extension?.issue?.key || req?.payload?.issueKey || null;
}

function extractProjectKey(req, issue) {
  return (
    req?.context?.extension?.project?.key ||
    req?.context?.extension?.gadgetConfiguration?.projectKey ||
    issue?.fields?.project?.key ||
    req?.payload?.projectKey ||
    null
  );
}

async function buildIssueSnapshot(issueKey, explicitProjectKey = null) {
  const { issue, remoteLinks } = await getIssueWithLinks(issueKey);
  const projectKey = issue?.fields?.project?.key || explicitProjectKey;
  const projectConfig = await getProjectConfig(projectKey);
  const [storedRecord, currentUser, isProjectAdmin] = await Promise.all([
    getIssueRecord(issueKey),
    getCurrentUser(),
    checkProjectAdmin(projectKey),
  ]);

  const evaluation = evaluateCompliance({
    issue,
    remoteLinks,
    storedRecord,
    frameworkId: projectConfig.frameworkId,
    policy: projectConfig.policy,
  });

  const frameworkComparison = evaluateAllFrameworks({
    issue,
    remoteLinks,
    storedRecord,
    policy: projectConfig.policy,
  });

  const sealVerification = verifySealChain(storedRecord.seals);

  return {
    issueKey: evaluation.issueKey,
    projectKey,
    isProjectAdmin,
    evaluation,
    frameworkComparison,
    storedRecord,
    sealVerification,
    currentUser: {
      accountId: currentUser.accountId,
      displayName: currentUser.displayName,
    },
    frameworkId: projectConfig.frameworkId,
    policy: projectConfig.policy,
    frameworks: Object.values(FRAMEWORKS),
    auditPackMarkdown: buildAuditPackMarkdown(evaluation, storedRecord),
  };
}

async function buildAndSyncSnapshot(issueKey, explicitProjectKey = null) {
  const snapshot = await buildIssueSnapshot(issueKey, explicitProjectKey);
  await syncIssueComplianceProperty(snapshot.issueKey, snapshot.evaluation);
  return snapshot;
}

resolver.define('getIssueCompliance', async (req) => {
  const issueKey = extractIssueKey(req);
  if (!issueKey) {
    throw new Error('Unable to determine Jira issue key from context.');
  }
  return buildIssueSnapshot(issueKey, extractProjectKey(req));
});

resolver.define('updateProjectFramework', async (req) => {
  const issueKey = extractIssueKey(req);
  let projectKey = req?.context?.extension?.project?.key || null;
  if (!projectKey && issueKey) {
    projectKey = deriveProjectKeyFromIssue(issueKey);
  }
  if (!projectKey) {
    projectKey = req?.payload?.projectKey || null;
  }
  if (!projectKey) {
    throw new Error('projectKey is required to update compliance framework.');
  }
  await assertProjectAdmin(projectKey, 'switch the project compliance standard');

  const projectConfig = await setProjectConfig(projectKey, {
    frameworkId: req?.payload?.frameworkId,
  });

  if (issueKey) {
    return buildAndSyncSnapshot(issueKey, projectKey);
  }
  return { ok: true, projectKey, projectConfig };
});

resolver.define('updateProjectPolicy', async (req) => {
  const projectKey = extractProjectKey(req);
  if (!projectKey) {
    throw new Error('projectKey is required to update governance policy.');
  }
  await assertProjectAdmin(projectKey, 'update project governance policy');
  const current = await getProjectConfig(projectKey);
  const projectConfig = await setProjectConfig(projectKey, {
    frameworkId: current.frameworkId,
    policy: {
      ...current.policy,
      ...(req?.payload?.policy || {}),
    },
  });
  return { ok: true, projectKey, projectConfig };
});

resolver.define('getCiWebhookSetup', async (req) => {
  const projectKey = extractProjectKey(req);
  if (!projectKey) {
    throw new Error('projectKey is required.');
  }
  const [isAdmin, secret] = await Promise.all([
    checkProjectAdmin(projectKey),
    getProjectWebhookSecret(projectKey),
  ]);
  if (!isAdmin) {
    return {
      projectKey,
      webhookUrl: null,
      configured: Boolean(secret),
      secretPreview: null,
    };
  }
  let webhookUrl = '<deploy-app-to-generate-webtrigger-url>';
  try {
    webhookUrl = await webTrigger.getUrl('complygate-ci-webhook');
  } catch {
    // Fallback before first cloud deployment
  }
  return {
    projectKey,
    webhookUrl,
    configured: Boolean(secret),
    secretPreview: secret ? `${secret.slice(0, 8)}...${secret.slice(-4)}` : null,
  };
});

resolver.define('rotateCiWebhookSecret', async (req) => {
  const projectKey = extractProjectKey(req);
  if (!projectKey) {
    throw new Error('projectKey is required.');
  }
  await assertProjectAdmin(projectKey, 'rotate the CI/CD webhook secret');
  let webhookUrl = '<deploy-app-to-generate-webtrigger-url>';
  try {
    webhookUrl = await webTrigger.getUrl('complygate-ci-webhook');
  } catch {
    // Fallback before first cloud deployment
  }
  const { secret, rotatedAt } = await rotateProjectWebhookSecret(projectKey);
  return {
    projectKey,
    webhookUrl,
    configured: true,
    newSecret: secret,
    secretPreview: `${secret.slice(0, 8)}...${secret.slice(-4)}`,
    rotatedAt,
  };
});

resolver.define('setRiskOverride', async (req) => {
  const issueKey = extractIssueKey(req);
  if (!issueKey) {
    throw new Error('issueKey is required.');
  }
  const normalizedOverride = String(req?.payload?.riskOverride || 'AUTO')
    .trim()
    .toUpperCase();
  if (!VALID_RISK_OVERRIDES.has(normalizedOverride)) {
    throw new Error('Invalid riskOverride value.');
  }

  const { issue } = await getIssueWithLinks(issueKey);
  const projectKey = issue?.fields?.project?.key || extractProjectKey(req);
  const autoRisk = inferRiskLevel(issue, null);

  if (
    normalizedOverride !== 'AUTO' &&
    (RISK_RANK[normalizedOverride] || 0) < (RISK_RANK[autoRisk] || 0)
  ) {
    await assertProjectAdmin(
      projectKey,
      `downgrade risk classification below auto-detected ${autoRisk} tier`
    );
  }

  const record = await getIssueRecord(issueKey);
  await saveIssueRecord(issueKey, {
    ...record,
    riskOverride: normalizedOverride === 'AUTO' ? null : normalizedOverride,
  });
  return buildAndSyncSnapshot(issueKey, projectKey);
});

resolver.define('addEvidence', async (req) => {
  const issueKey = extractIssueKey(req);
  if (!issueKey) {
    throw new Error('issueKey is required.');
  }
  const currentUser = await getCurrentUser();
  await appendEvidence(issueKey, {
    type: req?.payload?.type,
    summary: req?.payload?.summary,
    referenceUrl: req?.payload?.referenceUrl,
    source: 'UI',
    loggedBy: currentUser.displayName || currentUser.accountId,
  });
  return buildAndSyncSnapshot(issueKey, extractProjectKey(req));
});

resolver.define('signOffChange', async (req) => {
  const issueKey = extractIssueKey(req);
  if (!issueKey) {
    throw new Error('issueKey is required.');
  }
  const [{ issue }, currentUser] = await Promise.all([
    getIssueWithLinks(issueKey),
    getCurrentUser(),
  ]);
  await recordSignOff(
    issueKey,
    {
      accountId: currentUser.accountId,
      displayName: currentUser.displayName,
      role: req?.payload?.role || 'Peer Reviewer',
    },
    { authorAccountId: resolveAuthorAccountId(issue) }
  );
  return buildAndSyncSnapshot(issueKey, issue?.fields?.project?.key || extractProjectKey(req));
});

resolver.define('revokeSignOff', async (req) => {
  const issueKey = extractIssueKey(req);
  const accountId = req?.payload?.accountId;
  if (!issueKey || !accountId) {
    throw new Error('issueKey and accountId are required.');
  }
  const [{ issue }, currentUser, record] = await Promise.all([
    getIssueWithLinks(issueKey),
    getCurrentUser(),
    getIssueRecord(issueKey),
  ]);
  const projectKey = issue?.fields?.project?.key || extractProjectKey(req);
  const [projectConfig, isAdmin] = await Promise.all([
    getProjectConfig(projectKey),
    checkProjectAdmin(projectKey),
  ]);
  const target = record.approvers.find((a) => a.accountId === accountId);
  const canRevoke =
    currentUser.accountId === accountId ||
    isAdmin ||
    Boolean(projectConfig.policy?.sandboxModeEnabled && target?.isSimulated);
  if (!canRevoke) {
    throw new Error(
      'Only the approver themselves or a Project Administrator can revoke this sign-off.'
    );
  }
  await revokeSignOff(issueKey, accountId);
  return buildAndSyncSnapshot(issueKey, projectKey);
});

resolver.define('grantEmergencyWaiver', async (req) => {
  const issueKey = extractIssueKey(req);
  if (!issueKey) {
    throw new Error('issueKey is required.');
  }
  const [{ issue, remoteLinks }, currentUser, storedRecord] = await Promise.all([
    getIssueWithLinks(issueKey),
    getCurrentUser(),
    getIssueRecord(issueKey),
  ]);
  const projectKey = issue?.fields?.project?.key || extractProjectKey(req);
  if (!projectKey) {
    throw new Error('projectKey is required to grant an emergency waiver.');
  }
  await assertProjectAdmin(projectKey, 'grant an emergency compliance waiver');

  const projectConfig = await getProjectConfig(projectKey);
  const evaluation = evaluateCompliance({
    issue,
    remoteLinks,
    storedRecord,
    frameworkId: projectConfig.frameworkId,
    policy: projectConfig.policy,
  });

  if (
    evaluation.authorAccountId &&
    currentUser?.accountId &&
    evaluation.authorAccountId === currentUser.accountId
  ) {
    throw new Error(
      'Separation of Duties: change authors cannot grant an emergency waiver on their own issue.'
    );
  }
  if (evaluation.sodViolation) {
    throw new Error(
      'Cannot grant an emergency waiver while an active Separation of Duties self-approval violation exists. Revoke the self-approval first.'
    );
  }

  await grantIssueWaiver(issueKey, projectKey, {
    reason: req?.payload?.reason,
    incidentRef: req?.payload?.incidentRef,
    ttlHours: req?.payload?.ttlHours,
    grantedByAccountId: currentUser.accountId,
    grantedByName: currentUser.displayName || currentUser.accountId,
  });
  return buildAndSyncSnapshot(issueKey, projectKey);
});

resolver.define('revokeEmergencyWaiver', async (req) => {
  const issueKey = extractIssueKey(req);
  if (!issueKey) {
    throw new Error('issueKey is required.');
  }
  const [{ issue }, currentUser] = await Promise.all([
    getIssueWithLinks(issueKey),
    getCurrentUser(),
  ]);
  const projectKey = issue?.fields?.project?.key || extractProjectKey(req);
  if (!projectKey) {
    throw new Error('projectKey is required to revoke an emergency waiver.');
  }
  await assertProjectAdmin(projectKey, 'revoke an emergency compliance waiver');
  await revokeIssueWaiver(
    issueKey,
    currentUser.displayName || currentUser.accountId || 'Project Admin'
  );
  return buildAndSyncSnapshot(issueKey, projectKey);
});

resolver.define('simulateDemoPeerSignOff', async (req) => {
  const issueKey = extractIssueKey(req);
  if (!issueKey) {
    throw new Error('issueKey is required.');
  }
  const { issue } = await getIssueWithLinks(issueKey);
  const projectKey = issue?.fields?.project?.key || extractProjectKey(req);
  const projectConfig = await getProjectConfig(projectKey);
  if (!projectConfig.policy?.sandboxModeEnabled) {
    throw new Error(
      'Judge Sandbox is disabled while Production Mode is active. Enable it in Project Policy to run demo helpers.'
    );
  }
  const existing = await getIssueRecord(issueKey);
  const hasPeer1 = existing.approvers.some(
    (a) => a.accountId === 'complygate-demo-peer-1' || a.accountId === 'complygate-demo-peer-reviewer'
  );
  const needsSecondPeer = Boolean(hasPeer1 && projectConfig.policy?.requireDualSignOffOnCritical);

  await recordSignOff(
    issueKey,
    needsSecondPeer
      ? {
          accountId: 'complygate-demo-peer-2',
          displayName: 'Demo Compliance Lead [Judge Sandbox]',
          role: 'Simulated 2nd Independent Peer',
          isSimulated: true,
        }
      : {
          accountId: 'complygate-demo-peer-1',
          displayName: 'Demo Security Reviewer [Judge Sandbox]',
          role: 'Simulated Independent Peer',
          isSimulated: true,
        },
    { authorAccountId: resolveAuthorAccountId(issue) }
  );
  return buildAndSyncSnapshot(issueKey, projectKey);
});

resolver.define('deleteEvidence', async (req) => {
  const issueKey = extractIssueKey(req);
  const evidenceId = req?.payload?.evidenceId;
  if (!issueKey || !evidenceId) {
    throw new Error('issueKey and evidenceId are required.');
  }
  const [{ issue }, currentUser, record] = await Promise.all([
    getIssueWithLinks(issueKey),
    getCurrentUser(),
    getIssueRecord(issueKey),
  ]);
  const projectKey = issue?.fields?.project?.key || extractProjectKey(req);
  const [projectConfig, isAdmin] = await Promise.all([
    getProjectConfig(projectKey),
    checkProjectAdmin(projectKey),
  ]);
  const target = record.evidence.find((e) => e.id === evidenceId);
  if (!projectConfig.policy?.sandboxModeEnabled) {
    const isOwnUiEntry =
      target?.source === 'UI' &&
      (target?.loggedBy === currentUser.displayName ||
        target?.loggedBy === currentUser.accountId);
    if (!isAdmin && !isOwnUiEntry) {
      throw new Error(
        'Only a Project Administrator or the original UI author can delete evidence in Production Mode.'
      );
    }
  }
  await deleteEvidence(issueKey, evidenceId);
  return buildAndSyncSnapshot(issueKey, projectKey);
});

resolver.define('resetDemoState', async (req) => {
  const issueKey = extractIssueKey(req);
  if (!issueKey) {
    throw new Error('issueKey is required.');
  }
  const { issue } = await getIssueWithLinks(issueKey);
  const projectKey = issue?.fields?.project?.key || extractProjectKey(req);
  const projectConfig = await getProjectConfig(projectKey);
  if (!projectConfig.policy?.sandboxModeEnabled) {
    throw new Error(
      'Judge Sandbox is disabled while Production Mode is active. Resetting audit trails is blocked.'
    );
  }
  await resetIssueRecord(issueKey);
  return buildAndSyncSnapshot(issueKey, projectKey);
});

resolver.define('sealAndExportAuditPack', async (req) => {
  const issueKey = extractIssueKey(req);
  if (!issueKey) {
    throw new Error('issueKey is required.');
  }

  const snapshot = await buildIssueSnapshot(issueKey, extractProjectKey(req));
  if (snapshot.evaluation.verdict === 'BLOCKED' || snapshot.evaluation.sodViolation) {
    throw new Error(
      'Cannot seal a BLOCKED ticket. Resolve SoD violations, open blockers, or missing required controls first.'
    );
  }
  if (
    snapshot.evaluation.latestSeal &&
    !snapshot.evaluation.driftDetected &&
    snapshot.evaluation.latestSeal.frameworkId === snapshot.frameworkId
  ) {
    return snapshot;
  }

  const seals = snapshot.storedRecord.seals || [];
  const previousHash = seals.length > 0 ? seals[seals.length - 1].hash : 'GENESIS';

  const seal = createAuditSeal({
    evaluation: snapshot.evaluation,
    evidence: snapshot.storedRecord.evidence,
    approver: snapshot.storedRecord.approver,
    approvers: snapshot.storedRecord.approvers,
    previousHash,
    sealedBy: snapshot.currentUser.displayName || snapshot.currentUser.accountId,
  });

  await appendSeal(issueKey, seal);
  const updatedRecord = await clearDriftEvents(issueKey);
  const { issue, remoteLinks } = await getIssueWithLinks(issueKey);
  const postSealEval = evaluateCompliance({
    issue,
    remoteLinks,
    storedRecord: updatedRecord,
    frameworkId: snapshot.frameworkId,
    policy: snapshot.policy,
  });

  const adf = buildAuditPackAdf(postSealEval, updatedRecord);
  await postAuditComment(issueKey, adf);

  return buildAndSyncSnapshot(issueKey, snapshot.projectKey);
});

resolver.define('seedDemoEvidence', async (req) => {
  const issueKey = extractIssueKey(req);
  if (!issueKey) {
    throw new Error('issueKey is required.');
  }
  const { issue } = await getIssueWithLinks(issueKey);
  const projectKey = issue?.fields?.project?.key || extractProjectKey(req);
  const projectConfig = await getProjectConfig(projectKey);
  if (!projectConfig.policy?.sandboxModeEnabled) {
    throw new Error(
      'Judge Sandbox is disabled while Production Mode is active. Enable it in Project Policy to seed demo evidence.'
    );
  }
  const currentUser = await getCurrentUser();
  const loggedBy = currentUser.displayName || currentUser.accountId;
  const existing = await getIssueRecord(issueKey);
  const existingKeys = new Set(existing.evidence.map((e) => `${e.type}::${e.summary}`));

  const demoEntries = [
    {
      type: 'CI_TEST',
      summary: 'Unit & integration suite passed (148/148 checks, 96% branch coverage).',
      referenceUrl: 'https://github.com/org/regulated-service/actions/runs/demo-101',
      source: 'MCP_AGENT',
      loggedBy,
    },
    {
      type: 'SECURITY_SCAN',
      summary: 'SAST + dependency vulnerability scan clean (0 critical/high CVEs).',
      referenceUrl: 'https://github.com/org/regulated-service/security/code-scanning',
      source: 'MCP_AGENT',
      loggedBy,
    },
    {
      type: 'ROLLBACK_PLAN',
      summary: 'Feature-flag kill switch + DB backward-compatible migration rollback verified in staging.',
      referenceUrl: 'https://confluence.atlassian.net/wiki/spaces/SEC/pages/rollback-runbook',
      source: 'ROVO_AGENT',
      loggedBy,
    },
  ];

  for (const item of demoEntries) {
    if (!existingKeys.has(`${item.type}::${item.summary}`)) {
      await appendEvidence(issueKey, item);
    }
  }

  return buildAndSyncSnapshot(issueKey, extractProjectKey(req));
});

resolver.define('getProjectDashboard', async (req) => {
  const projectKey = extractProjectKey(req);
  if (!projectKey) {
    throw new Error('Unable to determine Jira project key from context.');
  }

  const [projectConfig, issues, isProjectAdmin] = await Promise.all([
    getProjectConfig(projectKey),
    searchProjectIssues(projectKey, 20),
    checkProjectAdmin(projectKey),
  ]);
  const issueKeys = issues.map((i) => i.key);
  const [remoteLinksMap, recordsMap] = await Promise.all([
    getRemoteLinksBatch(issueKeys),
    getIssueRecordsBatch(issueKeys),
  ]);

  const rows = [];
  const evaluations = [];
  let driftAlertCount = 0;

  for (const issue of issues) {
    const storedRecord = recordsMap.get(String(issue.key).toUpperCase()) || {};
    const evaluation = evaluateCompliance({
      issue,
      remoteLinks: remoteLinksMap.get(issue.key) || [],
      storedRecord,
      frameworkId: projectConfig.frameworkId,
      policy: projectConfig.policy,
    });
    evaluations.push(evaluation);
    const driftCount = Array.isArray(storedRecord.driftEvents)
      ? storedRecord.driftEvents.length
      : 0;
    if (evaluation.driftDetected || driftCount > 0) {
      driftAlertCount += 1;
    }
    rows.push({
      issueKey: evaluation.issueKey,
      summary: evaluation.summary,
      status: issue.fields?.status?.name || 'Unknown',
      riskLevel: evaluation.riskLevel,
      score: evaluation.score,
      verdict: evaluation.verdict,
      missingItems: evaluation.missingItems,
      sodViolation: evaluation.sodViolation,
      driftDetected: evaluation.driftDetected,
      driftCount,
      waiverActive: evaluation.waiverActive,
      waiverExpired: evaluation.waiverExpired,
      latestSealHash: evaluation.latestSeal?.hash ? evaluation.latestSeal.hash.slice(0, 12) : null,
    });
  }

  const readyCount = rows.filter((r) => r.verdict === 'READY_TO_SHIP').length;
  const conditionalCount = rows.filter((r) => r.verdict === 'CONDITIONAL_REVIEW').length;
  const waivedCount = rows.filter((r) => r.verdict === 'WAIVED').length;
  const blockedCount = rows.filter((r) => r.verdict === 'BLOCKED').length;
  const averageScore =
    rows.length > 0
      ? Math.round(rows.reduce((sum, r) => sum + r.score, 0) / rows.length)
      : 0;
  const stats = {
    total: rows.length,
    readyCount,
    conditionalCount,
    waivedCount,
    blockedCount,
    averageScore,
    driftAlertCount,
  };
  const framework = FRAMEWORKS[projectConfig.frameworkId] || FRAMEWORKS.SOC2_CC8_1;
  const analytics = computeProjectAnalytics(evaluations);
  const projectCsv = buildProjectCsvReport(rows);
  const projectMarkdown = buildProjectReleaseMarkdown({
    projectKey,
    framework,
    policy: projectConfig.policy,
    stats,
    rows,
  });
  const projectAuditJson = buildProjectAuditJson({
    projectKey,
    framework,
    policy: projectConfig.policy,
    stats,
    rows,
  });

  return {
    projectKey,
    isProjectAdmin,
    frameworkId: projectConfig.frameworkId,
    policy: projectConfig.policy,
    frameworks: Object.values(FRAMEWORKS),
    stats,
    verdictDistribution: analytics.verdictDistribution,
    controlPassRates: analytics.controlPassRates,
    projectCsv,
    projectMarkdown,
    projectAuditJson,
    issues: rows,
  };
});

export const resolverHandler = resolver.getDefinitions();
