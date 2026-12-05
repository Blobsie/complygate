import { deriveProjectKeyFromIssue, evaluateCompliance } from '../core/complianceEngine.js';
import * as defaultJiraService from '../services/jiraService.js';
import * as defaultStorageService from '../services/storageService.js';

export function createDriftWatcher({ jiraService, storageService }) {
  async function handleIssueUpdated(event = {}) {
    const issueIdOrKey = event?.issue?.key || event?.issue?.id;
    if (!issueIdOrKey) {
      return { skipped: true, reason: 'missing_issue' };
    }

    const hasExplicitKey = Boolean(event?.issue?.key);
    let storedRecord = hasExplicitKey
      ? await storageService.getIssueRecord(event.issue.key)
      : null;

    if (hasExplicitKey && storedRecord.seals.length === 0) {
      return { skipped: true, reason: 'unsealed' };
    }

    const { issue, remoteLinks } = await jiraService.getIssueWithLinksAsApp(issueIdOrKey);
    const issueKey = issue?.key || event?.issue?.key || String(issueIdOrKey);
    if (!storedRecord || issueKey !== event?.issue?.key) {
      storedRecord = await storageService.getIssueRecord(issueKey);
      if (storedRecord.seals.length === 0) {
        return { skipped: true, reason: 'unsealed' };
      }
    }

    const latestSeal = storedRecord.seals[storedRecord.seals.length - 1];
    const projectKey = issue?.fields?.project?.key || deriveProjectKeyFromIssue(issueKey);
    const projectConfig = await storageService.getProjectConfig(projectKey);

    const evaluation = evaluateCompliance({
      issue,
      remoteLinks,
      storedRecord,
      frameworkId: projectConfig.frameworkId,
      policy: projectConfig.policy,
    });

    if (evaluation.stateFingerprint === latestSeal.stateFingerprint) {
      return { drifted: false };
    }

    const actor =
      event?.atlassianId ||
      event?.user?.displayName ||
      event?.user?.accountId ||
      'Jira User';

    const driftEvent = {
      detectedAt: new Date().toISOString(),
      actor,
      previousSealHash: latestSeal.hash,
      previousScore: latestSeal.score,
      currentScore: evaluation.score,
      currentVerdict: evaluation.verdict,
      missingItems: evaluation.missingItems,
    };

    await storageService.appendDriftEvent(issueKey, driftEvent);
    if (typeof jiraService.syncIssueComplianceProperty === 'function') {
      await jiraService.syncIssueComplianceProperty(issueKey, evaluation, { asApp: true });
    }
    return { drifted: true, driftEvent };
  }

  return { handleIssueUpdated };
}

const defaultWatcher = createDriftWatcher({
  jiraService: defaultJiraService,
  storageService: defaultStorageService,
});

export const handleIssueUpdated = defaultWatcher.handleIssueUpdated;
