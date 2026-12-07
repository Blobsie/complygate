import { createHash, randomUUID } from 'node:crypto';

export const FRAMEWORKS = {
  SOC2_CC8_1: {
    id: 'SOC2_CC8_1',
    name: 'SOC 2 Type II — Change Management',
    standardCode: 'SOC 2 CC8.1',
    description:
      'Controls authorizing, testing, peer-approving, and documenting changes to production systems.',
    highRiskRequiresDualSignOff: true,
    requiredControls: [
      'risk_classified',
      'rollback_plan',
      'verification_evidence',
      'no_open_blockers',
      'separation_of_duties',
      'audit_sealed',
    ],
  },
  HIPAA_CHANGE: {
    id: 'HIPAA_CHANGE',
    name: 'HIPAA Security Rule — Technical Change Control',
    standardCode: 'HIPAA 164.312 / 164.308',
    description:
      'Safeguards for systems handling ePHI, emphasizing risk classification, rollback resilience, and verified access/security checks.',
    highRiskRequiresDualSignOff: true,
    requiredControls: [
      'risk_classified',
      'rollback_plan',
      'verification_evidence',
      'no_open_blockers',
      'separation_of_duties',
      'audit_sealed',
    ],
  },
  ISO27001_A832: {
    id: 'ISO27001_A832',
    name: 'ISO/IEC 27001:2022 — Change Management',
    standardCode: 'ISO 27001 A.8.32',
    description:
      'Formal change evaluation, impact/rollback planning, testing verification, and independent authorization.',
    highRiskRequiresDualSignOff: true,
    requiredControls: [
      'risk_classified',
      'rollback_plan',
      'verification_evidence',
      'no_open_blockers',
      'separation_of_duties',
      'audit_sealed',
    ],
  },
};

export const EVIDENCE_TYPES = [
  'CI_TEST',
  'SECURITY_SCAN',
  'QA_VERIFICATION',
  'ROLLBACK_PLAN',
  'PEER_REVIEW',
  'OTHER',
];

const PROJECT_KEY_RE = /^[A-Z][A-Z0-9_]{0,29}$/;
const ISSUE_KEY_RE = /^[A-Z][A-Z0-9_]{0,29}-\d+$/;

export function validateProjectKey(projectKey) {
  const normalized = String(projectKey || '').trim().toUpperCase();
  if (!PROJECT_KEY_RE.test(normalized)) {
    throw new Error('Invalid Jira projectKey format.');
  }
  return normalized;
}

export function validateIssueKey(issueKey) {
  const normalized = String(issueKey || '').trim().toUpperCase();
  if (!ISSUE_KEY_RE.test(normalized)) {
    throw new Error('Invalid Jira issueKey format.');
  }
  return normalized;
}

export function deriveProjectKeyFromIssue(issueKey) {
  const match = String(issueKey || '')
    .trim()
    .match(/^([A-Za-z][A-Za-z0-9_]{0,29})-\d+$/);
  return match ? match[1].toUpperCase() : null;
}

export function sanitizeEvidenceInput(entry = {}) {
  const normalizedType = String(entry?.type || 'OTHER').trim().toUpperCase();
  const type = EVIDENCE_TYPES.includes(normalizedType) ? normalizedType : 'OTHER';
  const summary = String(entry?.summary || '').trim().slice(0, 500);
  if (!summary) {
    throw new Error('Evidence summary is required');
  }
  const referenceUrl = String(entry?.referenceUrl || '').trim().slice(0, 1000);
  if (referenceUrl && !/^https?:\/\//i.test(referenceUrl)) {
    throw new Error('referenceUrl must start with http:// or https://');
  }
  const source = (String(entry?.source || 'UI').trim() || 'UI').slice(0, 64);
  const loggedBy = (String(entry?.loggedBy || 'system').trim() || 'system').slice(0, 128);
  return { type, summary, referenceUrl, source, loggedBy };
}

export const ALLOWED_WAIVER_TTL_HOURS = [24, 48, 72, 168];

/**
 * Validates break-glass emergency waiver parameters.
 */
export function sanitizeWaiverInput(input = {}) {
  const reason = String(input?.reason || '').trim().slice(0, 500);
  if (reason.length < 20) {
    throw new Error('Emergency waiver justification must be at least 20 characters.');
  }
  const incidentRef = String(input?.incidentRef || '').trim().slice(0, 120);
  const parsedTtl =
    input?.ttlHours === undefined || input?.ttlHours === null || input?.ttlHours === ''
      ? 24
      : Number(input.ttlHours);
  if (!Number.isInteger(parsedTtl) || !ALLOWED_WAIVER_TTL_HOURS.includes(parsedTtl)) {
    throw new Error(
      `Invalid waiver TTL. Allowed durations (hours): ${ALLOWED_WAIVER_TTL_HOURS.join(', ')}.`
    );
  }
  return { reason, incidentRef, ttlHours: parsedTtl };
}

export function normalizeWaiver(waiver) {
  if (!waiver || typeof waiver !== 'object' || !waiver.id || !waiver.expiresAt) {
    return null;
  }
  return {
    id: String(waiver.id),
    reason: String(waiver.reason || '').slice(0, 500),
    incidentRef: String(waiver.incidentRef || '').slice(0, 120),
    ttlHours: Number(waiver.ttlHours) || 24,
    grantedByAccountId: waiver.grantedByAccountId ? String(waiver.grantedByAccountId) : null,
    grantedByName: String(waiver.grantedByName || waiver.grantedByAccountId || 'Project Admin'),
    grantedAt: waiver.grantedAt || null,
    expiresAt: String(waiver.expiresAt),
    revokedAt: waiver.revokedAt || null,
    revokedBy: waiver.revokedBy || null,
    expiredNotifiedAt: waiver.expiredNotifiedAt || null,
  };
}

/**
 * Computes real-time emergency waiver status against an explicit or current clock.
 */
export function getWaiverState(waiver, nowMs = Date.now()) {
  const normalized = normalizeWaiver(waiver);
  if (!normalized) {
    return { status: 'NONE', active: false, expired: false, revoked: false, waiver: null };
  }
  if (normalized.revokedAt) {
    return {
      status: 'REVOKED',
      active: false,
      expired: false,
      revoked: true,
      waiver: normalized,
    };
  }
  const expiresMs = Date.parse(normalized.expiresAt);
  if (!Number.isFinite(expiresMs) || nowMs >= expiresMs) {
    return {
      status: 'EXPIRED',
      active: false,
      expired: true,
      revoked: false,
      waiver: normalized,
    };
  }
  return {
    status: 'ACTIVE',
    active: true,
    expired: false,
    revoked: false,
    waiver: normalized,
  };
}

export const RISK_RANK = {
  LOW: 1,
  MEDIUM: 2,
  HIGH: 3,
  CRITICAL: 4,
};

export const DEFAULT_POLICY = {
  minPassingScore: 85,
  requireDualSignOffOnCritical: false,
  requireSealBeforeDone: false,
  strictWorkflowGate: false,
  sandboxModeEnabled: true,
};

export function normalizePolicy(policy = {}) {
  const rawScore = Number(policy?.minPassingScore);
  const minPassingScore = Number.isFinite(rawScore)
    ? Math.min(100, Math.max(50, Math.round(rawScore)))
    : DEFAULT_POLICY.minPassingScore;
  return {
    minPassingScore,
    requireDualSignOffOnCritical: Boolean(policy?.requireDualSignOffOnCritical),
    requireSealBeforeDone: Boolean(policy?.requireSealBeforeDone),
    strictWorkflowGate: Boolean(policy?.strictWorkflowGate),
    sandboxModeEnabled:
      policy?.sandboxModeEnabled === undefined
        ? DEFAULT_POLICY.sandboxModeEnabled
        : Boolean(policy.sandboxModeEnabled),
  };
}

export function resolveAuthorAccountId(issue) {
  const fields = issue?.fields || {};
  return (
    fields.assignee?.accountId ||
    fields.reporter?.accountId ||
    fields.creator?.accountId ||
    null
  );
}

export function normalizeApprovers(storedRecord = {}) {
  const list = Array.isArray(storedRecord?.approvers)
    ? storedRecord.approvers.filter((a) => a?.accountId)
    : [];
  const legacy = storedRecord?.approver?.accountId ? [storedRecord.approver] : [];
  const source = list.length > 0 ? list : legacy;
  const byAccount = new Map();
  for (const item of source) {
    byAccount.set(item.accountId, item);
  }
  return Array.from(byAccount.values());
}

/**
 * Pure sign-off transition helper: logs author self-approval attempts into sodAttempts,
 * and strips any prior rejected self-approval from approvers once an independent peer signs.
 */
export function applySignOffToRecord(
  record = {},
  approver,
  { authorAccountId = null, signedAt = new Date().toISOString() } = {}
) {
  if (!approver?.accountId) {
    throw new Error('approver.accountId is required');
  }
  const existingApprovers = normalizeApprovers(record);
  const existingAttempts = Array.isArray(record?.sodAttempts) ? record.sodAttempts : [];

  const nextApprover = {
    accountId: approver.accountId,
    displayName: approver.displayName || approver.accountId,
    role: approver.role || 'Peer Reviewer',
    isSimulated: Boolean(approver.isSimulated),
    signedAt,
  };

  const isSelfApproval = Boolean(
    authorAccountId && nextApprover.accountId === authorAccountId
  );

  const nextAttempts = isSelfApproval
    ? [
        ...existingAttempts,
        {
          accountId: nextApprover.accountId,
          displayName: nextApprover.displayName,
          attemptedAt: signedAt,
        },
      ].slice(-20)
    : existingAttempts.slice(-20);

  const baseApprovers = isSelfApproval
    ? existingApprovers
    : existingApprovers.filter((a) => !authorAccountId || a.accountId !== authorAccountId);

  const nextApprovers = [
    ...baseApprovers.filter((a) => a.accountId !== nextApprover.accountId),
    nextApprover,
  ];

  return {
    ...record,
    approver: nextApprovers.length > 0 ? nextApprovers[nextApprovers.length - 1] : null,
    approvers: nextApprovers,
    sodAttempts: nextAttempts,
  };
}

const REGULATED_KEYWORDS = [
  'payment',
  'ledger',
  'auth',
  'phi',
  'ephi',
  'pii',
  'hipaa',
  'soc2',
  'security',
  'migration',
  'production',
  'billing',
  'patient',
  'encryption',
];

const ROLLBACK_KEYWORDS = [
  'rollback',
  'roll back',
  'backout',
  'back-out',
  'revert',
  'recovery',
  'restore',
  'fallback',
  'feature flag',
  'kill switch',
  'runbook',
];

const VERIFICATION_EVIDENCE_TYPES = new Set([
  'CI_TEST',
  'SECURITY_SCAN',
  'QA_VERIFICATION',
]);

const NEGATED_ROLLBACK_RE =
  /\b(?:no|without|not|never|cannot|can't|won't|don't|do not|does not|doesn't|lacks?|missing)\s+(?:have\s+)?(?:a\s+|an\s+|any\s+|to\s+)?(?:rollback|roll back|backout|back-out|revert|recovery|restore|fallback|feature flag|kill switch|runbook)(?:\s+(?:plan|strategy|procedure|runbook|needed|required|possible|available))?|\b(?:rollback|roll back|backout|back-out|revert|recovery|restore|fallback|runbook)(?:\s+(?:plan|procedure|strategy))?\s*(?:(?::|-|is|are|=)\s*)?(?:none|n\/a|na|tbd|todo|pending|unknown|not needed|not required|not applicable|not possible|impossible|unavailable|skipped|null)\b/gi;

function hasValidRollbackNarrative(text) {
  if (!text) return false;
  const cleaned = String(text).toLowerCase().replace(NEGATED_ROLLBACK_RE, ' ');
  return ROLLBACK_KEYWORDS.some((kw) => cleaned.includes(kw));
}

/**
 * Extracts plain text recursively from Jira Atlassian Document Format (ADF) or strings.
 */
export function extractPlainText(adfOrString) {
  if (!adfOrString) return '';
  if (typeof adfOrString === 'string') return adfOrString.trim();
  if (Array.isArray(adfOrString)) {
    return adfOrString.map(extractPlainText).filter(Boolean).join(' ').trim();
  }
  if (typeof adfOrString === 'object') {
    const parts = [];
    if (typeof adfOrString.text === 'string') {
      parts.push(adfOrString.text);
    }
    if (Array.isArray(adfOrString.content)) {
      parts.push(extractPlainText(adfOrString.content));
    }
    return parts.filter(Boolean).join(' ').replace(/\s+/g, ' ').trim();
  }
  return '';
}

/**
 * Infers risk level (LOW | MEDIUM | HIGH | CRITICAL) from Jira fields or explicit override.
 */
export function inferRiskLevel(issue, explicitOverride) {
  const validLevels = new Set(['LOW', 'MEDIUM', 'HIGH', 'CRITICAL']);
  if (explicitOverride && validLevels.has(String(explicitOverride).toUpperCase())) {
    return String(explicitOverride).toUpperCase();
  }

  const fields = issue?.fields || {};
  const priorityName = String(fields.priority?.name || '').toLowerCase();
  const labels = Array.isArray(fields.labels)
    ? fields.labels.map((l) => String(l).toLowerCase())
    : [];
  const textBlob = [
    fields.summary || '',
    extractPlainText(fields.description),
    labels.join(' '),
  ]
    .join(' ')
    .toLowerCase();

  const matchedKeywords = REGULATED_KEYWORDS.filter((kw) => textBlob.includes(kw));

  if (
    priorityName === 'highest' ||
    priorityName === 'blocker' ||
    labels.includes('critical') ||
    labels.includes('risk:critical') ||
    matchedKeywords.length >= 3
  ) {
    return 'CRITICAL';
  }

  if (
    priorityName === 'high' ||
    labels.includes('high-risk') ||
    labels.includes('risk:high') ||
    matchedKeywords.length >= 1
  ) {
    return 'HIGH';
  }

  if (priorityName === 'low' || priorityName === 'lowest' || labels.includes('low-risk')) {
    return 'LOW';
  }

  return 'MEDIUM';
}

function stableStringify(value) {
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map(stableStringify).join(',')}]`;
  }
  const keys = Object.keys(value).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${stableStringify(value[k])}`).join(',')}}`;
}

function computeSha256(data) {
  return createHash('sha256').update(stableStringify(data)).digest('hex');
}

function classifyRemoteLinks(remoteLinks = []) {
  return remoteLinks.map((link) => {
    const title = link?.object?.title || link?.relationship || 'External Link';
    const url = link?.object?.url || '';
    const lower = `${title} ${url}`.toLowerCase();
    let category = 'OTHER';
    if (
      lower.includes('confluence') ||
      lower.includes('/wiki/') ||
      lower.includes('runbook') ||
      lower.includes('rollback')
    ) {
      category = 'RUNBOOK_OR_DOC';
    } else if (
      lower.includes('github.com') ||
      lower.includes('bitbucket') ||
      lower.includes('gitlab') ||
      lower.includes('/pull/') ||
      lower.includes('/actions/') ||
      lower.includes('ci')
    ) {
      category = 'PR_OR_CI';
    }
    return { id: link?.id, title, url, category };
  });
}

function isComplyGateSystemComment(text) {
  return /^\s*complygate\s+(audit\s+pack|emergency\s+waiver\s+expired)\b/i.test(
    String(text || '')
  );
}

function computeStateFingerprint({
  issueKey,
  frameworkId,
  riskLevel,
  summary,
  descriptionText,
  authorAccountId,
  openBlockers,
  remoteLinks,
  evidence,
  approvers,
  policy,
  waiver,
  waiverStatus,
}) {
  return computeSha256({
    issueKey,
    frameworkId,
    riskLevel,
    summaryHash: computeSha256(summary),
    descriptionHash: computeSha256(descriptionText),
    authorAccountId: authorAccountId || null,
    openBlockers: openBlockers.map((b) => b.key).sort(),
    remoteLinks: remoteLinks.map((l) => l.url).sort(),
    evidenceIds: evidence
      .map((e) => `${e.id || ''}:${e.type}:${e.summary}:${e.referenceUrl || ''}`)
      .sort(),
    approvers: approvers.map((a) => `${a.accountId}:${a.signedAt || ''}`).sort(),
    policyMinScore: policy.minPassingScore,
    policyDualSignOff: policy.requireDualSignOffOnCritical,
    policySandboxMode: policy.sandboxModeEnabled,
    waiverStateKey: waiver
      ? `${waiver.id}:${waiver.expiresAt}:${waiver.grantedByAccountId || ''}:${
          waiverStatus || (waiver.revokedAt ? 'REVOKED' : 'ACTIVE')
        }`
      : null,
  });
}

/**
 * Evaluates a Jira issue against the selected compliance framework and project policy.
 */
export function evaluateCompliance({
  issue,
  remoteLinks = [],
  storedRecord = {},
  frameworkId = 'SOC2_CC8_1',
  policy = {},
  now = Date.now(),
}) {
  const framework = FRAMEWORKS[frameworkId] || FRAMEWORKS.SOC2_CC8_1;
  const activePolicy = normalizePolicy(policy);
  const fields = issue?.fields || {};
  const issueKey = issue?.key || 'UNKNOWN';
  const summary = fields.summary || '(Untitled Issue)';
  const descriptionText = extractPlainText(fields.description);
  const commentsText = Array.isArray(fields.comment?.comments)
    ? fields.comment.comments
        .map((c) => extractPlainText(c.body))
        .filter((text) => !isComplyGateSystemComment(text))
        .join(' ')
    : '';

  const evidence = Array.isArray(storedRecord?.evidence) ? storedRecord.evidence : [];
  const approvers = normalizeApprovers(storedRecord);
  const waiverState = getWaiverState(storedRecord?.waiver, now);
  const seals = Array.isArray(storedRecord?.seals) ? storedRecord.seals : [];
  const latestSeal = seals.length > 0 ? seals[seals.length - 1] : null;
  const riskLevel = inferRiskLevel(issue, storedRecord?.riskOverride);
  const detectedLinks = classifyRemoteLinks(remoteLinks);

  // 1. Risk classified (15 pts)
  const riskClassifiedPassed =
    framework.id === 'ISO27001_A832'
      ? (descriptionText.length >= 60 || Boolean(storedRecord?.riskOverride)) && Boolean(riskLevel)
      : descriptionText.length >= 40 && Boolean(riskLevel);

  // 2. Rollback plan (20 pts)
  const combinedNarrative = `${descriptionText} ${commentsText}`.toLowerCase();
  const hasRollbackText = hasValidRollbackNarrative(combinedNarrative);
  const hasRunbookLink = detectedLinks.some((l) => l.category === 'RUNBOOK_OR_DOC');
  const hasRollbackEvidence = evidence.some((e) => e.type === 'ROLLBACK_PLAN');
  const rollbackPassed = hasRollbackText || hasRunbookLink || hasRollbackEvidence;

  // 3. Verification evidence (20 pts)
  const hasVerificationEvidence = evidence.some((e) =>
    VERIFICATION_EVIDENCE_TYPES.has(e.type)
  );
  const hasPrOrCiLink = detectedLinks.some((l) => l.category === 'PR_OR_CI');
  const hasSecurityScan = evidence.some((e) => e.type === 'SECURITY_SCAN');
  const evidenceBlob = evidence.map((e) => `${e.type} ${e.summary}`).join(' ').toLowerCase();
  const hasHipaaSafeguard =
    hasSecurityScan ||
    /\b(ephi|phi|hipaa|privacy|encryption|aes-256|access control|audit log|baa)\b/i.test(
      evidenceBlob
    ) ||
    /\b(?:ephi|phi|hipaa|encryption|access control|audit log)\b[^.!\n]{0,40}\b(?:verified|validated|audited|tested|passed|clean|compliant)\b/i.test(
      combinedNarrative
    );
  const hasIsoTestingEvidence =
    evidence.some((e) => e.type === 'QA_VERIFICATION') ||
    (evidence.some((e) => e.type === 'CI_TEST') &&
      (evidence.some((e) => e.type === 'PEER_REVIEW' || e.type === 'SECURITY_SCAN') ||
        /\b(test plan|change impact|staging|uat|post-implementation)\b/i.test(
          `${combinedNarrative} ${evidenceBlob}`
        )));
  const verificationPassed =
    framework.id === 'HIPAA_CHANGE'
      ? (hasVerificationEvidence || hasPrOrCiLink) && hasHipaaSafeguard
      : framework.id === 'ISO27001_A832'
        ? hasIsoTestingEvidence
        : hasVerificationEvidence || hasPrOrCiLink;

  // 4. No open blockers (15 pts)
  const issueLinks = Array.isArray(fields.issuelinks) ? fields.issuelinks : [];
  const openBlockers = issueLinks
    .filter((link) => {
      const inward = String(link?.type?.inward || '').toLowerCase();
      const statusCat = String(
        link?.inwardIssue?.fields?.status?.statusCategory?.key || ''
      ).toLowerCase();
      return (
        (inward.includes('blocked') || inward.includes('depends on')) &&
        link?.inwardIssue &&
        statusCat !== 'done'
      );
    })
    .map((link) => ({
      key: link.inwardIssue.key,
      summary: link.inwardIssue.fields?.summary || '',
      status: link.inwardIssue.fields?.status?.name || 'Open',
    }));
  const noBlockersPassed = openBlockers.length === 0;

  // 5. Separation of Duties (20 pts)
  const authorAccountId = resolveAuthorAccountId(issue);
  const requiredApprovals =
    riskLevel === 'CRITICAL' && activePolicy.requireDualSignOffOnCritical ? 2 : 1;
  const sodViolators = approvers.filter(
    (a) => authorAccountId && a.accountId === authorAccountId
  );
  const simulatedBlocked =
    !activePolicy.sandboxModeEnabled && approvers.some((a) => Boolean(a.isSimulated));
  const sodViolation = sodViolators.length > 0;
  const validApprovers = approvers.filter(
    (a) =>
      (!authorAccountId || a.accountId !== authorAccountId) &&
      (activePolicy.sandboxModeEnabled || !a.isSimulated)
  );
  const sodPassed = !sodViolation && validApprovers.length >= requiredApprovals;

  // 6. Tamper-evident Audit Seal (10 pts)
  const stateFingerprint = computeStateFingerprint({
    issueKey,
    frameworkId: framework.id,
    riskLevel,
    summary,
    descriptionText,
    authorAccountId,
    openBlockers,
    remoteLinks: detectedLinks,
    evidence,
    approvers,
    policy: activePolicy,
    waiver: waiverState.waiver,
    waiverStatus: waiverState.status,
  });
  const sealValid =
    Boolean(latestSeal) &&
    latestSeal.stateFingerprint === stateFingerprint &&
    latestSeal.frameworkId === framework.id;
  const driftDetected =
    Boolean(latestSeal) && latestSeal.stateFingerprint !== stateFingerprint;

  const controls = [
    {
      id: 'risk_classified',
      name: 'Scope & Risk Classification',
      weight: 15,
      passed: riskClassifiedPassed,
      detail: riskClassifiedPassed
        ? `Classified as ${riskLevel} risk with documented scope (${descriptionText.length} chars).`
        : framework.id === 'ISO27001_A832'
          ? 'ISO 27001 A.8.32 requires at least 60 characters of documented scope/impact or an explicit risk classification override.'
          : 'Issue description must be at least 40 characters to document change scope and impact.',
      remediation:
        framework.id === 'ISO27001_A832'
          ? 'Add a formal change impact & scope summary (>= 60 chars) or set an explicit risk tier override.'
          : 'Add a clear change scope and risk impact summary (>= 40 chars) in the Jira description.',
    },
    {
      id: 'rollback_plan',
      name: 'Rollback / Recovery Plan',
      weight: 20,
      passed: rollbackPassed,
      detail: rollbackPassed
        ? 'Rollback/recovery procedure verified via narrative, Confluence runbook, or logged evidence.'
        : 'No rollback, backout, or recovery procedure detected.',
      remediation:
        'Document rollback steps in the issue, link a Confluence runbook, or log ROLLBACK_PLAN evidence.',
    },
    {
      id: 'verification_evidence',
      name: 'Testing & Security Verification',
      weight: 20,
      passed: verificationPassed,
      detail: verificationPassed
        ? 'Verification backed by logged test/security evidence or linked PR/CI build.'
        : framework.id === 'HIPAA_CHANGE' && (hasVerificationEvidence || hasPrOrCiLink)
          ? 'HIPAA 164.312 requires a SECURITY_SCAN or explicit ePHI/encryption safeguard note alongside tests.'
          : framework.id === 'ISO27001_A832'
            ? 'ISO 27001 A.8.32 requires QA_VERIFICATION or CI_TEST paired with SECURITY_SCAN, PEER_REVIEW, or a documented test plan / UAT / staging note.'
            : 'Missing CI test, security scan, or QA verification evidence.',
      remediation:
        framework.id === 'HIPAA_CHANGE'
          ? 'Log SECURITY_SCAN (or ePHI encryption/privacy verification) plus CI_TEST evidence.'
          : framework.id === 'ISO27001_A832'
            ? 'Log QA_VERIFICATION, or pair CI_TEST with SECURITY_SCAN / PEER_REVIEW / staging UAT evidence.'
            : 'Log CI_TEST / SECURITY_SCAN / QA_VERIFICATION evidence via UI, Rovo, or MCP agent.',
    },
    {
      id: 'no_open_blockers',
      name: 'No Unresolved Blockers',
      weight: 15,
      passed: noBlockersPassed,
      detail: noBlockersPassed
        ? 'Zero unresolved blocking Jira issues.'
        : `Blocked by ${openBlockers.map((b) => `${b.key} (${b.status})`).join(', ')}.`,
      remediation: 'Resolve or close all linked blocking Jira issues before release.',
    },
    {
      id: 'separation_of_duties',
      name: 'Separation of Duties (Peer Sign-Off)',
      weight: 20,
      passed: sodPassed,
      detail: sodViolation
        ? `SoD VIOLATION: ${sodViolators.map((a) => a.displayName || a.accountId).join(', ')} cannot self-approve their own change.`
        : !sodPassed && simulatedBlocked
          ? 'Simulated demo sign-offs are rejected in Production Mode. Record a real independent peer sign-off.'
          : sodPassed
            ? `Peer-approved (${validApprovers.length}/${requiredApprovals}) by ${validApprovers
                .map((a) => a.displayName || a.accountId)
                .join(', ')}.`
            : validApprovers.length > 0 && requiredApprovals === 2
              ? `${validApprovers.length}/2 independent peer approvals recorded (${validApprovers
                  .map((a) => a.displayName || a.accountId)
                  .join(', ')}). 1 additional independent reviewer required for CRITICAL risk.`
              : requiredApprovals === 2
                ? 'Awaiting 2 independent peer sign-offs (4-eyes control active for CRITICAL risk).'
                : 'Awaiting independent peer sign-off (must differ from change author).',
      remediation:
        requiredApprovals === 2
          ? 'Obtain 2 distinct peer sign-offs from teammates other than the change author.'
          : 'Have a teammate other than the assignee/author record peer sign-off in ComplyGate.',
    },
    {
      id: 'audit_sealed',
      name: 'Tamper-Evident SHA-256 Seal',
      weight: 10,
      passed: sealValid,
      detail: sealValid
        ? `Sealed (${latestSeal.hash.slice(0, 12)}...) matching current evidence state.`
        : latestSeal
          ? 'Evidence or issue context changed after the last seal — re-seal required.'
          : 'Not yet sealed for audit export.',
      remediation: 'Click "Seal & Post Audit Pack" or invoke generateAuditPack to anchor state.',
    },
  ];

  const score = controls.reduce((acc, c) => acc + (c.passed ? c.weight : 0), 0);
  const missingItems = controls.filter((c) => !c.passed).map((c) => c.name);
  const remediationSteps = controls.filter((c) => !c.passed).map((c) => c.remediation);

  const highRisk = riskLevel === 'HIGH' || riskLevel === 'CRITICAL';
  const highRiskCriticalMissing =
    highRisk && (!rollbackPassed || !verificationPassed || !sodPassed);

  let rawVerdict = 'CONDITIONAL_REVIEW';
  if (!noBlockersPassed || sodViolation || highRiskCriticalMissing) {
    rawVerdict = 'BLOCKED';
  } else if (score >= activePolicy.minPassingScore) {
    rawVerdict = 'READY_TO_SHIP';
  }

  // Emergency break-glass waivers cannot mask an active Separation of Duties self-approval.
  const verdict =
    !sodViolation &&
    waiverState.active &&
    (rawVerdict === 'BLOCKED' || rawVerdict === 'CONDITIONAL_REVIEW')
      ? 'WAIVED'
      : rawVerdict;

  return {
    issueKey,
    summary,
    framework,
    policy: activePolicy,
    riskLevel,
    score,
    verdict,
    rawVerdict,
    controls,
    missingItems,
    remediationSteps,
    authorAccountId,
    sodViolation,
    approvers,
    validApproverCount: validApprovers.length,
    requiredApprovals,
    waiver: waiverState.waiver,
    waiverActive: waiverState.active,
    waiverExpired: waiverState.expired,
    waiverState,
    openBlockers,
    detectedLinks,
    evidenceCount: evidence.length,
    latestSeal,
    driftDetected,
    stateFingerprint,
  };
}

function buildSealPayload({
  sealId,
  previousHash,
  sealedAt,
  sealedBy,
  score,
  verdict,
  frameworkId,
  stateFingerprint,
  evidenceCount,
  approverAccountId,
}) {
  return {
    sealId,
    previousHash: previousHash || 'GENESIS',
    sealedAt,
    sealedBy,
    score,
    verdict,
    frameworkId,
    stateFingerprint,
    evidenceCount,
    approverAccountId: approverAccountId || null,
  };
}

/**
 * Creates a chained, tamper-evident SHA-256 audit seal.
 */
export function createAuditSeal({
  evaluation,
  evidence = [],
  approver = null,
  approvers = null,
  previousHash = null,
  sealedBy = 'system',
  sealedAt = new Date().toISOString(),
}) {
  const sealId = randomUUID();
  const normalizedPrev = previousHash || 'GENESIS';
  const alreadySealed = Boolean(
    evaluation.controls?.find((c) => c.id === 'audit_sealed')?.passed
  );
  const sealedScore = Math.min(100, evaluation.score + (alreadySealed ? 0 : 10));
  const minPassingScore = evaluation.policy?.minPassingScore ?? DEFAULT_POLICY.minPassingScore;
  const sealedVerdict =
    evaluation.verdict === 'BLOCKED'
      ? 'BLOCKED'
      : evaluation.verdict === 'WAIVED'
        ? 'WAIVED'
        : sealedScore >= minPassingScore
          ? 'READY_TO_SHIP'
          : 'CONDITIONAL_REVIEW';

  const approverList = Array.isArray(approvers)
    ? approvers.filter((a) => a?.accountId)
    : approver?.accountId
      ? [approver]
      : [];
  const approverAccountId =
    approverList.length > 0
      ? approverList
          .map((a) => a.accountId)
          .sort()
          .join(',')
      : null;

  const payload = buildSealPayload({
    sealId,
    previousHash: normalizedPrev,
    sealedAt,
    sealedBy,
    score: sealedScore,
    verdict: sealedVerdict,
    frameworkId: evaluation.framework.id,
    stateFingerprint: evaluation.stateFingerprint,
    evidenceCount: evidence.length,
    approverAccountId,
  });

  const hash = computeSha256(payload);

  return {
    ...payload,
    hash,
  };
}

/**
 * Verifies hash integrity and chain continuity across an ordered list of seals.
 */
export function verifySealChain(seals = []) {
  if (!Array.isArray(seals) || seals.length === 0) {
    return { valid: true, count: 0, brokenIndex: -1 };
  }

  for (let i = 0; i < seals.length; i += 1) {
    const seal = seals[i];
    const expectedPrev = i === 0 ? 'GENESIS' : seals[i - 1].hash;
    if (seal.previousHash !== expectedPrev) {
      return { valid: false, count: seals.length, brokenIndex: i };
    }
    const recomputed = computeSha256(
      buildSealPayload({
        sealId: seal.sealId,
        previousHash: seal.previousHash,
        sealedAt: seal.sealedAt,
        sealedBy: seal.sealedBy,
        score: seal.score,
        verdict: seal.verdict,
        frameworkId: seal.frameworkId,
        stateFingerprint: seal.stateFingerprint,
        evidenceCount: seal.evidenceCount,
        approverAccountId: seal.approverAccountId,
      })
    );
    if (seal.hash !== recomputed) {
      return { valid: false, count: seals.length, brokenIndex: i };
    }
  }

  return { valid: true, count: seals.length, brokenIndex: -1 };
}

/**
 * Builds a clean Markdown Auditor Evidence Pack for Rovo / MCP outputs.
 */
export function buildAuditPackMarkdown(evaluation, storedRecord = {}) {
  const evidence = Array.isArray(storedRecord?.evidence) ? storedRecord.evidence : [];
  const approvers = normalizeApprovers(storedRecord);
  const seals = Array.isArray(storedRecord?.seals) ? storedRecord.seals : [];
  const latestSeal = seals.length > 0 ? seals[seals.length - 1] : evaluation.latestSeal;
  const approverSummary =
    approvers.length > 0
      ? approvers
          .map(
            (a) =>
              `${a.displayName || a.accountId}${a.isSimulated ? ' [Simulated Demo Peer]' : ''} (${a.signedAt})`
          )
          .join('; ')
      : 'Pending';

  const lines = [
    `## ComplyGate Auditor Evidence Pack — ${evaluation.issueKey}`,
    `- **Summary:** ${evaluation.summary}`,
    `- **Framework:** ${evaluation.framework.standardCode} (${evaluation.framework.name})`,
    `- **Risk Tier:** ${evaluation.riskLevel}`,
    `- **Readiness Score:** ${evaluation.score}/100`,
    `- **Verdict:** ${evaluation.verdict}`,
    `- **Peer Approver(s):** ${approverSummary}`,
    '',
    '### Control Checklist',
    ...evaluation.controls.map(
      (c) => `- [${c.passed ? 'x' : ' '}] **${c.name}** (${c.weight} pts): ${c.detail}`
    ),
    '',
    `### Logged Verification Evidence (${evidence.length})`,
    ...(evidence.length > 0
      ? evidence.map(
          (e) =>
            `- \`${e.type}\` via *${e.source || 'UI'}*: ${e.summary}${e.referenceUrl ? ` (${e.referenceUrl})` : ''}`
        )
      : ['- None logged yet.']),
  ];

  if (evaluation.waiver) {
    lines.push(
      '',
      '### Emergency Break-Glass Waiver',
      `- **Status:** ${evaluation.waiverState?.status || 'NONE'} (expires: ${evaluation.waiver.expiresAt})`,
      `- **Granted By:** ${evaluation.waiver.grantedByName} at ${evaluation.waiver.grantedAt}`,
      ...(evaluation.waiver.incidentRef
        ? [`- **Incident Reference:** ${evaluation.waiver.incidentRef}`]
        : []),
      `- **Justification:** ${evaluation.waiver.reason}`,
      ...(evaluation.waiver.revokedAt
        ? [`- **Revoked At:** ${evaluation.waiver.revokedAt} by ${evaluation.waiver.revokedBy || 'Admin'}`]
        : [])
    );
  }

  if (latestSeal) {
    lines.push(
      '',
      '### Tamper-Evident Audit Seal',
      `- **Seal ID:** \`${latestSeal.sealId}\``,
      `- **SHA-256 Hash:** \`${latestSeal.hash}\``,
      `- **Previous Hash:** \`${latestSeal.previousHash}\``,
      `- **Sealed At:** ${latestSeal.sealedAt} by ${latestSeal.sealedBy}`
    );
  }

  return lines.join('\n');
}

/**
 * Builds a valid Jira Atlassian Document Format (ADF) comment for audit trail archival.
 */
export function buildAuditPackAdf(evaluation, storedRecord = {}) {
  const evidence = Array.isArray(storedRecord?.evidence) ? storedRecord.evidence : [];
  const approvers = normalizeApprovers(storedRecord);
  const seals = Array.isArray(storedRecord?.seals) ? storedRecord.seals : [];
  const latestSeal = seals.length > 0 ? seals[seals.length - 1] : evaluation.latestSeal;
  const approverSummary =
    approvers.length > 0
      ? approvers
          .map(
            (a) =>
              `${a.displayName || a.accountId}${a.isSimulated ? ' [Simulated Demo Peer]' : ''} (${a.signedAt})`
          )
          .join('; ')
      : 'Pending';

  const paragraph = (label, value) => ({
    type: 'paragraph',
    content: [
      { type: 'text', text: `${label}: `, marks: [{ type: 'strong' }] },
      { type: 'text', text: String(value) },
    ],
  });

  const controlItems = evaluation.controls.map((c) => ({
    type: 'listItem',
    content: [
      {
        type: 'paragraph',
        content: [
          {
            type: 'text',
            text: `[${c.passed ? 'PASS' : 'FAIL'}] ${c.name} (${c.weight} pts) — `,
            marks: [{ type: 'strong' }],
          },
          { type: 'text', text: c.detail },
        ],
      },
    ],
  }));

  const content = [
    {
      type: 'heading',
      attrs: { level: 3 },
      content: [
        {
          type: 'text',
          text: `ComplyGate Audit Pack — ${evaluation.issueKey} (${evaluation.verdict})`,
        },
      ],
    },
    paragraph('Framework', `${evaluation.framework.standardCode} (${evaluation.framework.name})`),
    paragraph('Risk Tier / Score', `${evaluation.riskLevel} | ${evaluation.score}/100`),
    paragraph('Peer Approver(s)', approverSummary),
    {
      type: 'bulletList',
      content: controlItems,
    },
    paragraph(
      'Evidence Count',
      `${evidence.length} item(s) logged (${evidence.map((e) => e.type).join(', ') || 'none'})`
    ),
  ];

  if (evaluation.waiver) {
    content.push(
      paragraph(
        'Emergency Waiver',
        `${evaluation.waiverState?.status || 'RECORDED'} — Granted by ${evaluation.waiver.grantedByName}, expires ${evaluation.waiver.expiresAt}${evaluation.waiver.incidentRef ? ` (${evaluation.waiver.incidentRef})` : ''}: ${evaluation.waiver.reason}`
      )
    );
  }

  if (latestSeal) {
    content.push(
      paragraph('SHA-256 Seal', `${latestSeal.hash} (prev: ${latestSeal.previousHash})`)
    );
  }

  return {
    type: 'doc',
    version: 1,
    content,
  };
}

/**
 * Computes UI Kit 2 chart datasets across evaluated project issues.
 */
export function computeProjectAnalytics(evaluations = []) {
  const ready = evaluations.filter((e) => e.verdict === 'READY_TO_SHIP').length;
  const conditional = evaluations.filter((e) => e.verdict === 'CONDITIONAL_REVIEW').length;
  const blocked = evaluations.filter((e) => e.verdict === 'BLOCKED').length;
  const waived = evaluations.filter((e) => e.verdict === 'WAIVED').length;

  const verdictDistribution = [
    { verdict: 'Ready to Ship', count: ready, key: 'READY_TO_SHIP' },
    { verdict: 'Conditional', count: conditional, key: 'CONDITIONAL_REVIEW' },
    { verdict: 'Blocked', count: blocked, key: 'BLOCKED' },
    ...(waived > 0 ? [{ verdict: 'Waived', count: waived, key: 'WAIVED' }] : []),
  ];

  const controlOrder = [
    { id: 'risk_classified', label: 'Risk Scope' },
    { id: 'rollback_plan', label: 'Rollback' },
    { id: 'verification_evidence', label: 'CI & Security' },
    { id: 'no_open_blockers', label: 'No Blockers' },
    { id: 'separation_of_duties', label: 'Peer SoD' },
    { id: 'audit_sealed', label: 'SHA-256 Seal' },
  ];

  const total = evaluations.length;
  const controlPassRates = controlOrder.map(({ id, label }) => {
    if (total === 0) {
      return { control: label, passRate: 0 };
    }
    const passedCount = evaluations.filter((ev) =>
      ev.controls?.some((c) => c.id === id && c.passed)
    ).length;
    return {
      control: label,
      passRate: Math.round((passedCount / total) * 100),
    };
  });

  return { verdictDistribution, controlPassRates };
}

function escapeCsvCell(value) {
  const str = String(value ?? '');
  // Mitigate CWE-1236 CSV / Spreadsheet formula injection
  const safe = /^[=+\-@\t\r]/.test(str) ? `'${str}` : str;
  if (/[",\r\n]/.test(safe)) {
    return `"${safe.replace(/"/g, '""')}"`;
  }
  return safe;
}

/**
 * Generates an RFC-4180 CSV export for external SOC 2 / HIPAA auditors.
 */
export function buildProjectCsvReport(rows = []) {
  const header = 'IssueKey,Summary,RiskLevel,Score,Verdict,MissingControls,SealHash';
  const body = rows.map((row) =>
    [
      row.issueKey,
      row.summary,
      row.riskLevel,
      row.score,
      row.verdict,
      Array.isArray(row.missingItems) ? row.missingItems.join('; ') : '',
      row.latestSealHash || 'UNSEALED',
    ]
      .map(escapeCsvCell)
      .join(',')
  );
  return [header, ...body].join('\n');
}

/**
 * Evaluates an issue across all 3 supported compliance frameworks for side-by-side comparison.
 */
export function evaluateAllFrameworks({
  issue,
  remoteLinks = [],
  storedRecord = {},
  policy = {},
  now = Date.now(),
}) {
  return Object.values(FRAMEWORKS).map((fw) => {
    const ev = evaluateCompliance({
      issue,
      remoteLinks,
      storedRecord,
      frameworkId: fw.id,
      policy,
      now,
    });
    return {
      frameworkId: fw.id,
      standardCode: fw.standardCode,
      name: fw.name,
      score: ev.score,
      verdict: ev.verdict,
      missingCount: ev.missingItems.length,
      missingItems: ev.missingItems,
    };
  });
}

/**
 * Generates an executive Markdown Release Sign-Off Report for auditors and leadership.
 */
export function buildProjectReleaseMarkdown({
  projectKey,
  framework,
  policy = {},
  stats = {},
  rows = [],
  generatedAt = new Date().toISOString(),
}) {
  const activeFramework = framework || FRAMEWORKS.SOC2_CC8_1;
  const activePolicy = normalizePolicy(policy);
  const escapePipe = (val) => String(val ?? '').replace(/\|/g, '\\|').replace(/\r?\n/g, ' ');

  const lines = [
    `# ComplyGate Release Sign-Off Report — ${projectKey || 'UNKNOWN'}`,
    `- **Generated At:** ${generatedAt}`,
    `- **Active Compliance Standard:** ${activeFramework.standardCode} (${activeFramework.name})`,
    `- **Governance Policy:** Min Score ${activePolicy.minPassingScore}/100 | 4-Eyes Critical: ${
      activePolicy.requireDualSignOffOnCritical ? 'Enabled' : 'Disabled'
    } | Seal Before Done: ${
      activePolicy.requireSealBeforeDone ? 'Required' : 'Optional'
    } | Strict Gate: ${
      activePolicy.strictWorkflowGate ? 'Enabled' : 'Disabled'
    } | Mode: ${activePolicy.sandboxModeEnabled ? 'Judge Sandbox' : 'Production'}`,
    '',
    '## Executive Readiness Summary',
    `- **Issues Scanned:** ${stats.total ?? rows.length}`,
    `- **Average Readiness Score:** ${stats.averageScore ?? 0}/100`,
    `- **Ready to Ship:** ${stats.readyCount ?? 0} | **Conditional:** ${stats.conditionalCount ?? 0} | **Waived:** ${stats.waivedCount ?? 0} | **Blocked:** ${stats.blockedCount ?? 0} | **Drift Alerts:** ${stats.driftAlertCount ?? 0}`,
    '',
    '## Issue Readiness Ledger',
    '| Issue | Summary | Risk | Score | Verdict | Seal | Missing Controls |',
    '| --- | --- | --- | --- | --- | --- | --- |',
  ];

  if (rows.length === 0) {
    lines.push('| - | No issues scanned in project | - | - | - | - | - |');
  } else {
    for (const r of rows) {
      const gaps =
        Array.isArray(r.missingItems) && r.missingItems.length > 0
          ? r.missingItems.join('; ')
          : 'All controls passed';
      const sealCell = r.driftDetected
        ? `DRIFT (${r.latestSealHash || 'stale'})`
        : r.latestSealHash || 'UNSEALED';
      lines.push(
        `| ${escapePipe(r.issueKey)} | ${escapePipe(r.summary)} | ${escapePipe(r.riskLevel)} | ${r.score}/100 | ${escapePipe(r.verdict)} | ${escapePipe(sealCell)} | ${escapePipe(gaps)} |`
      );
    }
  }

  return lines.join('\n');
}

/**
 * Generates a machine-readable JSON auditor verification bundle.
 */
export function buildProjectAuditJson({
  projectKey,
  framework,
  policy = {},
  stats = {},
  rows = [],
  generatedAt = new Date().toISOString(),
}) {
  const activeFramework = framework || FRAMEWORKS.SOC2_CC8_1;
  return JSON.stringify(
    {
      schemaVersion: 'complygate.audit.v1',
      generatedAt,
      projectKey: projectKey || null,
      framework: {
        id: activeFramework.id,
        standardCode: activeFramework.standardCode,
        name: activeFramework.name,
      },
      policy: normalizePolicy(policy),
      stats,
      issues: rows,
    },
    null,
    2
  );
}

/**
 * Generates an actionable framework-tailored remediation plan and rollback template.
 */
export function buildRemediationPlan(evaluation) {
  const failing = (evaluation?.controls || []).filter((c) => !c.passed);
  const fwId = evaluation?.framework?.id || 'SOC2_CC8_1';
  const issueKey = evaluation?.issueKey || 'UNKNOWN';
  const riskLevel = evaluation?.riskLevel || 'MEDIUM';

  const prioritySteps = failing
    .slice()
    .sort((a, b) => b.weight - a.weight)
    .map((ctrl, idx) => ({
      priority: idx + 1,
      controlId: ctrl.id,
      controlName: ctrl.name,
      pointsRecoverable: ctrl.weight,
      action: ctrl.remediation,
    }));

  const rollbackRunbookTemplate = [
    `### Rollback & Recovery Runbook — ${issueKey} (${riskLevel} Risk / ${evaluation?.framework?.standardCode || fwId})`,
    '1. **Trigger Condition:** Error rate > 1% or P95 latency regression > 250ms within 15 minutes of deployment.',
    '2. **Immediate Backout:** Disable feature flag or revert deployment artifact to previous verified release tag.',
    fwId === 'HIPAA_CHANGE'
      ? '3. **ePHI Data Safeguard:** Confirm database schema rollback preserves audit log integrity and zero unencrypted ePHI exposure.'
      : fwId === 'ISO27001_A832'
        ? '3. **Post-Implementation Review:** Validate staging/UAT parity and record formal backout test confirmation.'
        : '3. **Verification:** Re-run health checks and smoke tests; confirm error budget stabilizes before closing incident.',
    '4. **Verification Owner:** Independent peer reviewer (non-author).',
  ].join('\n');

  const mcpEvidenceCommands = failing
    .filter((c) => c.id === 'rollback_plan' || c.id === 'verification_evidence')
    .map((c) =>
      c.id === 'rollback_plan'
        ? {
            tool: 'record-compliance-evidence',
            args: {
              issueKey,
              evidenceType: 'ROLLBACK_PLAN',
              summary: 'Verified feature-flag backout and previous release revert runbook.',
              source: 'MCP_AGENT',
            },
          }
        : {
            tool: 'record-compliance-evidence',
            args: {
              issueKey,
              evidenceType: fwId === 'HIPAA_CHANGE' ? 'SECURITY_SCAN' : 'CI_TEST',
              summary:
                fwId === 'HIPAA_CHANGE'
                  ? 'SAST & ePHI encryption access-control scan passed with 0 critical/high issues.'
                  : 'Automated CI unit & integration suite passed after latest commit.',
              source: 'MCP_AGENT',
            },
          }
    );

  return {
    issueKey,
    frameworkId: fwId,
    standardCode: evaluation?.framework?.standardCode || fwId,
    riskLevel,
    score: evaluation?.score ?? 0,
    verdict: evaluation?.verdict || 'BLOCKED',
    sodViolation: Boolean(evaluation?.sodViolation),
    waiverActive: Boolean(evaluation?.waiverActive),
    waiverExpired: Boolean(evaluation?.waiverExpired),
    prioritySteps,
    rollbackRunbookTemplate,
    mcpEvidenceCommands,
  };
}
