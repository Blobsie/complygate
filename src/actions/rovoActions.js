import {
  buildAuditPackAdf,
  buildAuditPackMarkdown,
  buildRemediationPlan,
  createAuditSeal,
  deriveProjectKeyFromIssue,
  evaluateCompliance,
  sanitizeEvidenceInput,
  validateProjectKey,
  verifySealChain,
} from '../core/complianceEngine.js';
import * as defaultJiraService from '../services/jiraService.js';
import * as defaultStorageService from '../services/storageService.js';

function readParam(payload, context, key, fallback = undefined) {
  if (payload && payload.inputs && payload.inputs[key] !== undefined) {
    return payload.inputs[key];
  }
  if (payload && payload[key] !== undefined) {
    return payload[key];
  }
  if (context && context.jira && context.jira[key] !== undefined) {
    return context.jira[key];
  }
  if (context && context.extension && context.extension.issue && key === 'issueKey') {
    return context.extension.issue.key;
  }
  if (context && context.extension && context.extension.project && key === 'projectKey') {
    return context.extension.project.key;
  }
  return fallback;
}

function deriveProjectKey(issueKey, explicitProjectKey) {
  if (explicitProjectKey) return String(explicitProjectKey).trim().toUpperCase();
  return deriveProjectKeyFromIssue(issueKey);
}

export function createRovoActions({ jiraService, storageService }) {
  async function evaluateChangeGate(payload = {}, context = {}) {
    const rawKey = readParam(payload, context, 'issueKey');
    if (!rawKey) {
      return {
        ok: false,
        error: 'Missing required parameter: issueKey (e.g., FIN-12).',
      };
    }
    const issueKey = String(rawKey).trim().toUpperCase();

    try {
      const { issue, remoteLinks } = await jiraService.getIssueWithLinks(issueKey);
      const projectKey =
        issue?.fields?.project?.key ||
        deriveProjectKey(issueKey, readParam(payload, context, 'projectKey'));
      const requestedFramework = readParam(payload, context, 'frameworkId');
      const projectConfig = await storageService.getProjectConfig(projectKey);
      const frameworkId = requestedFramework || projectConfig.frameworkId;

      const storedRecord = await storageService.getIssueRecord(issueKey);
      const evaluation = evaluateCompliance({
        issue,
        remoteLinks,
        storedRecord,
        frameworkId,
        policy: projectConfig.policy,
      });

      return {
        ok: true,
        issueKey: evaluation.issueKey,
        summary: evaluation.summary,
        framework: evaluation.framework.standardCode,
        riskLevel: evaluation.riskLevel,
        score: evaluation.score,
        verdict: evaluation.verdict,
        sodViolation: evaluation.sodViolation,
        waiverActive: evaluation.waiverActive,
        waiverExpired: evaluation.waiverExpired,
        waiver: evaluation.waiver,
        missingItems: evaluation.missingItems,
        remediationSteps: evaluation.remediationSteps,
        controls: evaluation.controls,
        latestSealHash: evaluation.latestSeal?.hash || null,
        message: `${evaluation.issueKey} scored ${evaluation.score}/100 (${evaluation.verdict}, ${evaluation.riskLevel} risk). Missing: ${
          evaluation.missingItems.length > 0 ? evaluation.missingItems.join(', ') : 'None'
        }.`,
      };
    } catch (err) {
      return {
        ok: false,
        error: err?.message || `Failed to evaluate compliance gate for ${issueKey}.`,
      };
    }
  }

  async function recordComplianceEvidence(payload = {}, context = {}) {
    const rawKey = readParam(payload, context, 'issueKey');
    const evidenceType = readParam(payload, context, 'evidenceType', 'OTHER');
    const summary = readParam(payload, context, 'summary');
    const referenceUrl = readParam(payload, context, 'referenceUrl', '');
    const source = readParam(payload, context, 'source', 'MCP_AGENT');

    if (!rawKey || !summary) {
      return {
        ok: false,
        error: 'Both issueKey and summary are required to record compliance evidence.',
      };
    }
    const issueKey = String(rawKey).trim().toUpperCase();

    let cleanEvidence;
    try {
      cleanEvidence = sanitizeEvidenceInput({
        type: evidenceType,
        summary,
        referenceUrl,
        source,
        loggedBy: 'agent',
      });
    } catch (err) {
      return {
        ok: false,
        error: err?.message || 'Invalid evidence payload.',
      };
    }

    let issue;
    let remoteLinks;
    try {
      ({ issue, remoteLinks } = await jiraService.getIssueWithLinks(issueKey));
    } catch (err) {
      return {
        ok: false,
        error: `Unable to load Jira issue ${issueKey}: ${err?.message || 'not found'}`,
      };
    }

    const canonicalKey = String(issue?.key || issueKey).toUpperCase();
    let loggedBy = 'agent';
    try {
      const user = await jiraService.getCurrentUser();
      loggedBy = user?.displayName || user?.accountId || 'agent';
    } catch {
      loggedBy = 'agent';
    }

    const { entry, record } = await storageService.appendEvidence(canonicalKey, {
      ...cleanEvidence,
      loggedBy,
    });

    const projectKey = issue?.fields?.project?.key || deriveProjectKey(canonicalKey);
    const projectConfig = await storageService.getProjectConfig(projectKey);

    const evaluation = evaluateCompliance({
      issue,
      remoteLinks,
      storedRecord: record,
      frameworkId: projectConfig.frameworkId,
      policy: projectConfig.policy,
    });

    if (typeof jiraService.syncIssueComplianceProperty === 'function') {
      await jiraService.syncIssueComplianceProperty(canonicalKey, evaluation);
    }

    return {
      ok: true,
      recordedEvidence: entry,
      issueKey: evaluation.issueKey,
      score: evaluation.score,
      verdict: evaluation.verdict,
      missingItems: evaluation.missingItems,
      message: `Recorded ${entry.type} evidence on ${evaluation.issueKey}. Updated score: ${evaluation.score}/100 (${evaluation.verdict}).`,
    };
  }

  async function scanProjectCompliance(payload = {}, context = {}) {
    const rawProjectKey = readParam(payload, context, 'projectKey');
    if (!rawProjectKey) {
      return {
        ok: false,
        error: 'Missing required parameter: projectKey (e.g., FIN).',
      };
    }

    try {
      const projectKey = validateProjectKey(rawProjectKey);
      const maxResultsRaw = Number(readParam(payload, context, 'maxResults', 25));
      const maxResults = Number.isFinite(maxResultsRaw)
        ? Math.min(Math.max(1, maxResultsRaw), 25)
        : 25;

      const projectConfig = await storageService.getProjectConfig(projectKey);
      const frameworkId = readParam(payload, context, 'frameworkId') || projectConfig.frameworkId;
      const issues = await jiraService.searchProjectIssues(projectKey, maxResults);
      const remoteLinksMap =
        typeof jiraService.getRemoteLinksBatch === 'function'
          ? await jiraService.getRemoteLinksBatch(issues.map((i) => i.key))
          : new Map();
      const recordsMap =
        typeof storageService.getIssueRecordsBatch === 'function'
          ? await storageService.getIssueRecordsBatch(issues.map((i) => i.key))
          : null;

      const results = [];
      for (const issue of issues) {
        const storedRecord = recordsMap
          ? recordsMap.get(String(issue.key).toUpperCase()) || {}
          : await storageService.getIssueRecord(issue.key);
        const evaluation = evaluateCompliance({
          issue,
          remoteLinks: remoteLinksMap.get(issue.key) || [],
          storedRecord,
          frameworkId,
          policy: projectConfig.policy,
        });
        results.push({
          issueKey: evaluation.issueKey,
          summary: evaluation.summary,
          riskLevel: evaluation.riskLevel,
          score: evaluation.score,
          verdict: evaluation.verdict,
          missingItems: evaluation.missingItems,
          sodViolation: evaluation.sodViolation,
        });
      }

      const priorityOrder = { BLOCKED: 0, CONDITIONAL_REVIEW: 1, WAIVED: 2, READY_TO_SHIP: 3 };
      results.sort((a, b) => {
        const diff = (priorityOrder[a.verdict] ?? 9) - (priorityOrder[b.verdict] ?? 9);
        return diff !== 0 ? diff : a.score - b.score;
      });

      const readyCount = results.filter((r) => r.verdict === 'READY_TO_SHIP').length;
      const conditionalCount = results.filter((r) => r.verdict === 'CONDITIONAL_REVIEW').length;
      const blockedCount = results.filter((r) => r.verdict === 'BLOCKED').length;
      const averageScore =
        results.length > 0
          ? Math.round(results.reduce((sum, r) => sum + r.score, 0) / results.length)
          : 0;

      return {
        ok: true,
        projectKey,
        frameworkId,
        totalScanned: results.length,
        readyCount,
        conditionalCount,
        blockedCount,
        averageScore,
        issues: results,
        message: `Scanned ${results.length} issue(s) in ${projectKey}: ${readyCount} READY_TO_SHIP, ${conditionalCount} CONDITIONAL_REVIEW, ${blockedCount} BLOCKED (avg ${averageScore}/100).`,
      };
    } catch (err) {
      return {
        ok: false,
        error: err?.message || `Failed to scan project ${rawProjectKey}.`,
      };
    }
  }

  async function generateAuditPack(payload = {}, context = {}) {
    const rawKey = readParam(payload, context, 'issueKey');
    if (!rawKey) {
      return {
        ok: false,
        error: 'Missing required parameter: issueKey.',
      };
    }
    const issueKey = String(rawKey).trim().toUpperCase();

    try {
      const postToJira = readParam(payload, context, 'postToJira', true) !== false;
      const { issue, remoteLinks } = await jiraService.getIssueWithLinks(issueKey);
      const projectKey = issue?.fields?.project?.key || deriveProjectKey(issueKey);
      const projectConfig = await storageService.getProjectConfig(projectKey);
      const frameworkId = projectConfig.frameworkId;

      let storedRecord = await storageService.getIssueRecord(issueKey);
      const preSealEval = evaluateCompliance({
        issue,
        remoteLinks,
        storedRecord,
        frameworkId,
        policy: projectConfig.policy,
      });

      if (preSealEval.verdict === 'BLOCKED' || preSealEval.sodViolation) {
        return {
          ok: false,
          issueKey: preSealEval.issueKey,
          score: preSealEval.score,
          verdict: preSealEval.verdict,
          missingItems: preSealEval.missingItems,
          error:
            'Cannot seal a BLOCKED ticket. Resolve SoD violations, open blockers, or missing required controls first.',
        };
      }

      if (
        preSealEval.latestSeal &&
        !preSealEval.driftDetected &&
        preSealEval.latestSeal.frameworkId === frameworkId
      ) {
        return {
          ok: true,
          alreadySealed: true,
          issueKey: preSealEval.issueKey,
          score: preSealEval.score,
          verdict: preSealEval.verdict,
          seal: preSealEval.latestSeal,
          commentPosted: false,
          auditPackMarkdown: buildAuditPackMarkdown(preSealEval, storedRecord),
          message: `${preSealEval.issueKey} already has a valid SHA-256 seal (${preSealEval.latestSeal.hash.slice(0, 12)}...) matching current state.`,
        };
      }

      let sealedBy = 'ComplyGate Agent';
      try {
        const user = await jiraService.getCurrentUser();
        sealedBy = user?.displayName || user?.accountId || sealedBy;
      } catch {
        // Keep default label when user profile is unavailable
      }

      const previousHash =
        storedRecord.seals.length > 0
          ? storedRecord.seals[storedRecord.seals.length - 1].hash
          : 'GENESIS';

      const seal = createAuditSeal({
        evaluation: preSealEval,
        evidence: storedRecord.evidence,
        approver: storedRecord.approver,
        approvers: storedRecord.approvers,
        previousHash,
        sealedBy,
      });

      storedRecord = await storageService.appendSeal(issueKey, seal);
      if (typeof storageService.clearDriftEvents === 'function') {
        storedRecord = await storageService.clearDriftEvents(issueKey);
      }

      const postSealEval = evaluateCompliance({
        issue,
        remoteLinks,
        storedRecord,
        frameworkId,
        policy: projectConfig.policy,
      });

      const markdown = buildAuditPackMarkdown(postSealEval, storedRecord);

      let commentPosted = false;
      if (postToJira) {
        const adf = buildAuditPackAdf(postSealEval, storedRecord);
        await jiraService.postAuditComment(issueKey, adf);
        commentPosted = true;
      }

      if (typeof jiraService.syncIssueComplianceProperty === 'function') {
        await jiraService.syncIssueComplianceProperty(issueKey, postSealEval);
      }

      return {
        ok: true,
        issueKey: postSealEval.issueKey,
        score: postSealEval.score,
        verdict: postSealEval.verdict,
        seal,
        commentPosted,
        auditPackMarkdown: markdown,
        message: `Generated tamper-evident audit pack for ${postSealEval.issueKey} (SHA-256: ${seal.hash.slice(0, 12)}...).`,
      };
    } catch (err) {
      return {
        ok: false,
        error: err?.message || `Failed to generate audit pack for ${issueKey}.`,
      };
    }
  }

  async function verifyAuditTrail(payload = {}, context = {}) {
    const rawKey = readParam(payload, context, 'issueKey');
    if (!rawKey) {
      return {
        ok: false,
        error: 'Missing required parameter: issueKey (e.g., FIN-12).',
      };
    }
    const issueKey = String(rawKey).trim().toUpperCase();

    try {
      const { issue, remoteLinks } = await jiraService.getIssueWithLinks(issueKey);
      const projectKey =
        issue?.fields?.project?.key ||
        deriveProjectKey(issueKey, readParam(payload, context, 'projectKey'));
      const projectConfig = await storageService.getProjectConfig(projectKey);
      const storedRecord = await storageService.getIssueRecord(issueKey);

      const seals = Array.isArray(storedRecord?.seals) ? storedRecord.seals : [];
      const driftEvents = Array.isArray(storedRecord?.driftEvents) ? storedRecord.driftEvents : [];
      const chain = verifySealChain(seals);
      const evaluation = evaluateCompliance({
        issue,
        remoteLinks,
        storedRecord,
        frameworkId: projectConfig.frameworkId,
        policy: projectConfig.policy,
      });

      let integrityStatus = 'VERIFIED';
      if (seals.length === 0) {
        integrityStatus = 'UNSEALED';
      } else if (!chain.valid) {
        integrityStatus = 'TAMPERED';
      } else if (evaluation.driftDetected || driftEvents.length > 0) {
        integrityStatus = 'DRIFT_DETECTED';
      }

      const hasSimulatedApproval = evaluation.approvers.some((a) => Boolean(a.isSimulated));

      return {
        ok: true,
        issueKey: evaluation.issueKey,
        integrityStatus,
        chainValid: chain.valid,
        brokenIndex: chain.brokenIndex,
        sealCount: chain.count,
        latestSealHash: evaluation.latestSeal?.hash || null,
        driftDetected: evaluation.driftDetected,
        driftEventCount: driftEvents.length,
        hasSimulatedApproval,
        approvers: evaluation.approvers,
        waiverActive: evaluation.waiverActive,
        waiverExpired: evaluation.waiverExpired,
        waiver: evaluation.waiver,
        score: evaluation.score,
        verdict: evaluation.verdict,
        message: `Audit trail for ${evaluation.issueKey}: ${integrityStatus} (${chain.count} seal(s), chainValid=${chain.valid}, score=${evaluation.score}/100, verdict=${evaluation.verdict}).`,
      };
    } catch (err) {
      return {
        ok: false,
        error: err?.message || `Failed to verify audit trail for ${issueKey}.`,
      };
    }
  }

  async function draftRemediationPlan(payload = {}, context = {}) {
    const rawKey = readParam(payload, context, 'issueKey');
    if (!rawKey) {
      return {
        ok: false,
        error: 'Missing required parameter: issueKey (e.g., FIN-12).',
      };
    }
    const issueKey = String(rawKey).trim().toUpperCase();

    try {
      const { issue, remoteLinks } = await jiraService.getIssueWithLinks(issueKey);
      const projectKey =
        issue?.fields?.project?.key ||
        deriveProjectKey(issueKey, readParam(payload, context, 'projectKey'));
      const requestedFramework = readParam(payload, context, 'frameworkId');
      const projectConfig = await storageService.getProjectConfig(projectKey);
      const frameworkId = requestedFramework || projectConfig.frameworkId;
      const storedRecord = await storageService.getIssueRecord(issueKey);

      const evaluation = evaluateCompliance({
        issue,
        remoteLinks,
        storedRecord,
        frameworkId,
        policy: projectConfig.policy,
      });

      const plan = buildRemediationPlan(evaluation);
      return {
        ok: true,
        ...plan,
        message: `Generated ${plan.standardCode} remediation plan for ${plan.issueKey}: ${plan.prioritySteps.length} step(s) needed.`,
      };
    } catch (err) {
      return {
        ok: false,
        error: err?.message || `Failed to build remediation plan for ${issueKey}.`,
      };
    }
  }

  return {
    evaluateChangeGate,
    recordComplianceEvidence,
    scanProjectCompliance,
    generateAuditPack,
    verifyAuditTrail,
    draftRemediationPlan,
  };
}

const defaultActions = createRovoActions({
  jiraService: defaultJiraService,
  storageService: defaultStorageService,
});

export const evaluateChangeGate = defaultActions.evaluateChangeGate;
export const recordComplianceEvidence = defaultActions.recordComplianceEvidence;
export const scanProjectCompliance = defaultActions.scanProjectCompliance;
export const generateAuditPack = defaultActions.generateAuditPack;
export const verifyAuditTrail = defaultActions.verifyAuditTrail;
export const draftRemediationPlan = defaultActions.draftRemediationPlan;
