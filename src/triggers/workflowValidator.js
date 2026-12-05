import { deriveProjectKeyFromIssue, evaluateCompliance } from '../core/complianceEngine.js';
import * as defaultJiraService from '../services/jiraService.js';
import * as defaultStorageService from '../services/storageService.js';

export function createWorkflowValidator({ jiraService, storageService }) {
  async function validateReleaseTransition(event = {}) {
    const issueIdOrKey = event?.issue?.key || event?.issue?.id;
    if (!issueIdOrKey) {
      return { result: true };
    }

    try {
      const { issue, remoteLinks } = await jiraService.getIssueWithLinksAsApp(issueIdOrKey);
      const issueKey = issue?.key || String(issueIdOrKey);
      const projectKey = issue?.fields?.project?.key || deriveProjectKeyFromIssue(issueKey);
      const projectConfig = await storageService.getProjectConfig(projectKey);
      const storedRecord = await storageService.getIssueRecord(issueKey);

      const evaluation = evaluateCompliance({
        issue,
        remoteLinks,
        storedRecord,
        frameworkId: projectConfig.frameworkId,
        policy: projectConfig.policy,
      });

      if (evaluation.verdict === 'BLOCKED') {
        const reason = evaluation.sodViolation
          ? 'Separation of Duties violation: author cannot self-approve this change.'
          : evaluation.waiverExpired
            ? `Emergency waiver expired — complete missing controls (${evaluation.missingItems.join(', ')}) or renew post-hoc audit review.`
            : `Missing required controls: ${evaluation.missingItems.join(', ')}.`;

        return {
          result: false,
          errorMessage: `ComplyGate BLOCKED (${evaluation.framework.standardCode}, ${evaluation.score}/100): ${reason}`,
        };
      }

      if (
        projectConfig.policy?.strictWorkflowGate &&
        evaluation.verdict !== 'READY_TO_SHIP' &&
        evaluation.verdict !== 'WAIVED'
      ) {
        return {
          result: false,
          errorMessage: `ComplyGate STRICT GATE (${evaluation.framework.standardCode}, ${evaluation.score}/100): Score must reach ${evaluation.policy.minPassingScore}/100 to transition. Missing: ${evaluation.missingItems.join(', ')}.`,
        };
      }

      if (
        projectConfig.policy?.requireSealBeforeDone &&
        (!evaluation.latestSeal || evaluation.driftDetected)
      ) {
        return {
          result: false,
          errorMessage: `ComplyGate SEAL REQUIRED (${evaluation.framework.standardCode}, ${evaluation.score}/100): ${
            evaluation.driftDetected
              ? 'Post-seal drift detected — re-seal this ticket before transitioning.'
              : 'Seal & Post Audit Pack is required before completing this workflow transition.'
          }`,
        };
      }

      return { result: true };
    } catch (err) {
      return {
        result: false,
        errorMessage: `ComplyGate could not verify release compliance (${err?.message || 'service unavailable'}). Transition blocked fail-closed.`,
      };
    }
  }

  return { validateReleaseTransition };
}

const defaultValidator = createWorkflowValidator({
  jiraService: defaultJiraService,
  storageService: defaultStorageService,
});

export const validateReleaseTransition = defaultValidator.validateReleaseTransition;
