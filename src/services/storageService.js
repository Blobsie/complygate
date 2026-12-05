import { randomBytes, randomUUID } from 'node:crypto';
import { kvs } from '@forge/kvs';
import {
  DEFAULT_POLICY,
  FRAMEWORKS,
  applySignOffToRecord,
  normalizeApprovers,
  normalizePolicy,
  normalizeWaiver,
  sanitizeEvidenceInput,
  sanitizeWaiverInput,
} from '../core/complianceEngine.js';

const MAX_EVIDENCE_ITEMS = 200;
const MAX_AUDIT_EVENTS = 20;
const MAX_SEALS = 100;
const MAX_ACTIVE_WAIVERS = 200;
const ACTIVE_WAIVERS_KEY = 'complygate:waivers:active';

const projectKeyFor = (projectKey) => `complygate:project:${String(projectKey).toUpperCase()}`;
const issueKeyFor = (issueKey) => `complygate:issue:${String(issueKey).toUpperCase()}`;
const webhookSecretKeyFor = (projectKey) =>
  `complygate:secret:webhook:${String(projectKey).toUpperCase()}`;

function normalizeStoredIssueRecord(stored = {}) {
  const approvers = normalizeApprovers(stored);
  return {
    evidence: Array.isArray(stored?.evidence)
      ? stored.evidence.slice(-MAX_EVIDENCE_ITEMS)
      : [],
    approver: approvers.length > 0 ? approvers[approvers.length - 1] : null,
    approvers,
    sodAttempts: Array.isArray(stored?.sodAttempts)
      ? stored.sodAttempts.slice(-MAX_AUDIT_EVENTS)
      : [],
    seals: Array.isArray(stored?.seals) ? stored.seals : [],
    driftEvents: Array.isArray(stored?.driftEvents)
      ? stored.driftEvents.slice(-MAX_AUDIT_EVENTS)
      : [],
    riskOverride: stored?.riskOverride || null,
    waiver: normalizeWaiver(stored?.waiver),
    waiverHistory: Array.isArray(stored?.waiverHistory)
      ? stored.waiverHistory.slice(-MAX_AUDIT_EVENTS)
      : [],
  };
}

export async function getProjectConfig(projectKey) {
  if (!projectKey) {
    return { frameworkId: 'SOC2_CC8_1', policy: { ...DEFAULT_POLICY } };
  }
  const stored = await kvs.get(projectKeyFor(projectKey));
  const frameworkId = stored && FRAMEWORKS[stored.frameworkId] ? stored.frameworkId : 'SOC2_CC8_1';
  return {
    frameworkId,
    policy: normalizePolicy(stored?.policy),
    updatedAt: stored?.updatedAt || null,
  };
}

export async function setProjectConfig(projectKey, config) {
  if (!projectKey) {
    throw new Error('projectKey is required');
  }
  const existing = await getProjectConfig(projectKey);
  const frameworkId = FRAMEWORKS[config?.frameworkId]
    ? config.frameworkId
    : existing.frameworkId;
  const policy = config?.policy ? normalizePolicy(config.policy) : existing.policy;
  const next = {
    frameworkId,
    policy,
    updatedAt: new Date().toISOString(),
  };
  await kvs.set(projectKeyFor(projectKey), next);
  return next;
}

export async function getIssueRecord(issueKey) {
  if (!issueKey) {
    return normalizeStoredIssueRecord();
  }
  const stored = await kvs.get(issueKeyFor(issueKey));
  return normalizeStoredIssueRecord(stored);
}

export async function getIssueRecordsBatch(issueKeys = []) {
  const result = new Map();
  const uniqueKeys = [...new Set(issueKeys.filter(Boolean).map((k) => String(k).toUpperCase()))];
  if (uniqueKeys.length === 0) return result;

  for (const k of uniqueKeys) {
    result.set(k, normalizeStoredIssueRecord());
  }

  if (typeof kvs.batchGet !== 'function') {
    const entries = await Promise.all(
      uniqueKeys.map(async (k) => [k, await getIssueRecord(k)])
    );
    for (const [k, rec] of entries) {
      result.set(k, rec);
    }
    return result;
  }

  const keyToIssue = new Map(uniqueKeys.map((k) => [issueKeyFor(k), k]));
  for (let i = 0; i < uniqueKeys.length; i += 25) {
    const chunk = uniqueKeys.slice(i, i + 25).map((k) => ({ key: issueKeyFor(k) }));
    const batch = await kvs.batchGet(chunk);
    for (const item of batch?.successfulKeys || []) {
      const issueKey = keyToIssue.get(item.key);
      if (issueKey) {
        result.set(issueKey, normalizeStoredIssueRecord(item.value));
      }
    }
  }
  return result;
}

export async function saveIssueRecord(issueKey, record) {
  if (!issueKey) {
    throw new Error('issueKey is required');
  }
  const normalized = {
    ...normalizeStoredIssueRecord(record),
    updatedAt: new Date().toISOString(),
  };
  await kvs.set(issueKeyFor(issueKey), normalized);
  return normalized;
}

export async function appendEvidence(issueKey, entry) {
  const clean = sanitizeEvidenceInput(entry);

  const record = await getIssueRecord(issueKey);
  const nextEntry = {
    id: randomUUID(),
    type: clean.type,
    summary: clean.summary,
    referenceUrl: clean.referenceUrl,
    source: clean.source,
    loggedBy: clean.loggedBy,
    loggedAt: new Date().toISOString(),
  };

  const nextRecord = {
    ...record,
    evidence: [...record.evidence, nextEntry].slice(-MAX_EVIDENCE_ITEMS),
  };

  await saveIssueRecord(issueKey, nextRecord);
  return { entry: nextEntry, record: nextRecord };
}

export async function recordSignOff(issueKey, approver, options = {}) {
  const record = await getIssueRecord(issueKey);
  const nextRecord = applySignOffToRecord(record, approver, options);
  await saveIssueRecord(issueKey, nextRecord);
  return nextRecord;
}

export async function revokeSignOff(issueKey, accountId) {
  if (!accountId) {
    throw new Error('accountId is required');
  }
  const record = await getIssueRecord(issueKey);
  const nextApprovers = record.approvers.filter((a) => a.accountId !== accountId);
  const nextRecord = {
    ...record,
    approver: nextApprovers.length > 0 ? nextApprovers[nextApprovers.length - 1] : null,
    approvers: nextApprovers,
  };
  await saveIssueRecord(issueKey, nextRecord);
  return nextRecord;
}

export async function deleteEvidence(issueKey, evidenceId) {
  if (!evidenceId) {
    throw new Error('evidenceId is required');
  }
  const record = await getIssueRecord(issueKey);
  const nextRecord = {
    ...record,
    evidence: record.evidence.filter((e) => e.id !== evidenceId),
  };
  await saveIssueRecord(issueKey, nextRecord);
  return nextRecord;
}

export async function getActiveWaiverIndex() {
  const entries = await kvs.get(ACTIVE_WAIVERS_KEY);
  return Array.isArray(entries) ? entries : [];
}

async function saveActiveWaiverIndex(entries) {
  const safe = (Array.isArray(entries) ? entries : []).slice(-MAX_ACTIVE_WAIVERS);
  await kvs.set(ACTIVE_WAIVERS_KEY, safe);
  return safe;
}

async function removeFromActiveWaiverIndex(issueKey) {
  const upperIssue = String(issueKey || '').toUpperCase();
  if (!upperIssue) return;
  const entries = await getActiveWaiverIndex();
  const next = entries.filter((e) => e?.issueKey !== upperIssue);
  if (next.length !== entries.length) {
    await saveActiveWaiverIndex(next);
  }
}

export async function grantIssueWaiver(
  issueKey,
  projectKey,
  { reason, incidentRef, ttlHours, grantedByAccountId, grantedByName }
) {
  if (!issueKey) {
    throw new Error('issueKey is required');
  }
  const clean = sanitizeWaiverInput({ reason, incidentRef, ttlHours });
  const nowMs = Date.now();
  const grantedAt = new Date(nowMs).toISOString();
  const expiresAt = new Date(nowMs + clean.ttlHours * 3600 * 1000).toISOString();
  const upperIssue = String(issueKey).toUpperCase();
  const upperProject = String(projectKey || '').toUpperCase();

  const waiver = {
    id: randomUUID(),
    ...clean,
    grantedByAccountId: grantedByAccountId || null,
    grantedByName: grantedByName || grantedByAccountId || 'Project Admin',
    grantedAt,
    expiresAt,
    revokedAt: null,
    revokedBy: null,
    expiredNotifiedAt: null,
  };

  const record = await getIssueRecord(upperIssue);
  const nextRecord = await saveIssueRecord(upperIssue, {
    ...record,
    waiver,
    waiverHistory: [...(record.waiverHistory || []), { action: 'GRANTED', ...waiver }].slice(
      -MAX_AUDIT_EVENTS
    ),
  });

  const index = await getActiveWaiverIndex();
  const filtered = index.filter((e) => e?.issueKey !== upperIssue);
  filtered.push({
    issueKey: upperIssue,
    projectKey: upperProject || null,
    waiverId: waiver.id,
    expiresAt,
    expiredNotifiedAt: null,
  });
  await saveActiveWaiverIndex(filtered);

  return { waiver, record: nextRecord };
}

export async function revokeIssueWaiver(issueKey, revokedBy = 'Project Admin') {
  if (!issueKey) {
    throw new Error('issueKey is required');
  }
  const upperIssue = String(issueKey).toUpperCase();
  const record = await getIssueRecord(upperIssue);
  if (!record.waiver) {
    await removeFromActiveWaiverIndex(upperIssue);
    return record;
  }

  const revokedAt = new Date().toISOString();
  const nextWaiver = {
    ...record.waiver,
    revokedAt,
    revokedBy: String(revokedBy || 'Project Admin').slice(0, 128),
  };
  const nextRecord = await saveIssueRecord(upperIssue, {
    ...record,
    waiver: nextWaiver,
    waiverHistory: [
      ...(record.waiverHistory || []),
      { action: 'REVOKED', waiverId: nextWaiver.id, revokedAt, revokedBy: nextWaiver.revokedBy },
    ].slice(-MAX_AUDIT_EVENTS),
  });

  await removeFromActiveWaiverIndex(upperIssue);
  return nextRecord;
}

export async function markWaiverExpiryNotified(issueKey, waiverId) {
  if (!issueKey) return null;
  const upperIssue = String(issueKey).toUpperCase();
  const record = await getIssueRecord(upperIssue);
  let nextRecord = record;

  if (record.waiver && (!waiverId || record.waiver.id === waiverId)) {
    const expiredNotifiedAt = new Date().toISOString();
    nextRecord = await saveIssueRecord(upperIssue, {
      ...record,
      waiver: {
        ...record.waiver,
        expiredNotifiedAt,
      },
    });
  }

  await removeFromActiveWaiverIndex(upperIssue);
  return nextRecord;
}

export async function resetIssueRecord(issueKey) {
  await removeFromActiveWaiverIndex(issueKey);
  return saveIssueRecord(issueKey, {
    evidence: [],
    approver: null,
    approvers: [],
    sodAttempts: [],
    seals: [],
    driftEvents: [],
    riskOverride: null,
    waiver: null,
    waiverHistory: [],
  });
}

export async function getProjectWebhookSecret(projectKey) {
  if (!projectKey) return null;
  const secret = await kvs.getSecret(webhookSecretKeyFor(projectKey));
  return typeof secret === 'string' && secret.length > 0 ? secret : null;
}

export async function rotateProjectWebhookSecret(projectKey) {
  if (!projectKey) {
    throw new Error('projectKey is required');
  }
  const secret = `cg_wh_${randomBytes(24).toString('hex')}`;
  await kvs.setSecret(webhookSecretKeyFor(projectKey), secret);
  return {
    secret,
    rotatedAt: new Date().toISOString(),
  };
}

export async function appendSeal(issueKey, seal) {
  const record = await getIssueRecord(issueKey);
  if (record.seals.length >= MAX_SEALS) {
    throw new Error(
      `Maximum seal limit (${MAX_SEALS}) reached for this issue to protect Forge KVS storage limits.`
    );
  }
  const nextRecord = {
    ...record,
    seals: [...record.seals, seal],
  };
  await saveIssueRecord(issueKey, nextRecord);
  return nextRecord;
}

export async function appendDriftEvent(issueKey, driftEvent) {
  const record = await getIssueRecord(issueKey);
  const nextEvents = [...record.driftEvents, driftEvent].slice(-20);
  const nextRecord = {
    ...record,
    driftEvents: nextEvents,
  };
  await saveIssueRecord(issueKey, nextRecord);
  return nextRecord;
}

export async function clearDriftEvents(issueKey) {
  const record = await getIssueRecord(issueKey);
  if (record.driftEvents.length === 0) return record;
  const nextRecord = {
    ...record,
    driftEvents: [],
  };
  await saveIssueRecord(issueKey, nextRecord);
  return nextRecord;
}
