import {
  buildAuditPackAdf,
  createAuditSeal,
  deriveProjectKeyFromIssue,
  evaluateCompliance,
} from '../core/complianceEngine.js';
import * as defaultJiraService from '../services/jiraService.js';
import * as defaultStorageService from '../services/storageService.js';

export function createWorkflowPostFunction({ jiraService, storageService }) {
  async function autoSealOnTransition(event = {}) {
    const issueIdOrKey = event?.issue?.key || event?.issue?.id;
    if (!issueIdOrKey) {
      return { skipped: true, reason: 'missing_issue' };
    }

    const { issue, remoteLinks } = await jiraService.getIssueWithLinksAsApp(issueIdOrKey);
    const issueKey = issue?.key || String(issueIdOrKey);
    const projectKey = issue?.fields?.project?.key || deriveProjectKeyFromIssue(issueKey);
    const projectConfig = await storageService.getProjectConfig(projectKey);
    const storedRecord = await storageService.getIssueRecord(issueKey);

    const preSealEval = evaluateCompliance({
      issue,
      remoteLinks,
      storedRecord,
      frameworkId: projectConfig.frameworkId,
      policy: projectConfig.policy,
    });

    if (preSealEval.verdict === 'BLOCKED') {
      return {
        skipped: true,
        reason: 'blocked',
        issueKey,
        score: preSealEval.score,
        verdict: preSealEval.verdict,
      };
    }

    if (preSealEval.latestSeal && !preSealEval.driftDetected) {
      return { skipped: true, reason: 'already_sealed', issueKey };
    }

    const seals = Array.isArray(storedRecord.seals) ? storedRecord.seals : [];
    const previousHash = seals.length > 0 ? seals[seals.length - 1].hash : 'GENESIS';

    const seal = createAuditSeal({
      evaluation: preSealEval,
      evidence: storedRecord.evidence,
      approver: storedRecord.approver,
      approvers: storedRecord.approvers,
      previousHash,
      sealedBy: 'ComplyGate Auto-Seal (Workflow)',
    });

    let updatedRecord = await storageService.appendSeal(issueKey, seal);
    if (typeof storageService.clearDriftEvents === 'function') {
      updatedRecord = await storageService.clearDriftEvents(issueKey);
    }

    const postSealEval = evaluateCompliance({
      issue,
      remoteLinks,
      storedRecord: updatedRecord,
      frameworkId: projectConfig.frameworkId,
      policy: projectConfig.policy,
    });

    const adf = buildAuditPackAdf(postSealEval, updatedRecord);
    await jiraService.postAuditCommentAsApp(issueKey, adf);
    if (typeof jiraService.syncIssueComplianceProperty === 'function') {
      await jiraService.syncIssueComplianceProperty(issueKey, postSealEval, { asApp: true });
    }

    return {
      sealed: true,
      issueKey,
      sealHash: seal.hash,
      score: postSealEval.score,
      verdict: postSealEval.verdict,
    };
  }

  return { autoSealOnTransition };
}

const defaultPostFunction = createWorkflowPostFunction({
  jiraService: defaultJiraService,
  storageService: defaultStorageService,
});

export const autoSealOnTransition = defaultPostFunction.autoSealOnTransition;
