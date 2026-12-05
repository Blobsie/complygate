import { deriveProjectKeyFromIssue, evaluateCompliance } from '../core/complianceEngine.js';
import * as defaultJiraService from '../services/jiraService.js';
import * as defaultStorageService from '../services/storageService.js';

const MAX_WAIVERS_PER_RUN = 20;

function buildWaiverExpiredAdf(evaluation, waiver) {
  return {
    type: 'doc',
    version: 1,
    content: [
      {
        type: 'heading',
        attrs: { level: 3 },
        content: [
          {
            type: 'text',
            text: `ComplyGate Emergency Waiver Expired — ${evaluation.issueKey}`,
          },
        ],
      },
      {
        type: 'paragraph',
        content: [
          {
            type: 'text',
            text: `The ${waiver.ttlHours}h break-glass waiver granted by ${waiver.grantedByName} expired at ${waiver.expiresAt}. `,
          },
          {
            type: 'text',
            text: `Current status reverted to ${evaluation.verdict} (${evaluation.score}/100).`,
            marks: [{ type: 'strong' }],
          },
        ],
      },
      {
        type: 'paragraph',
        content: [
          { type: 'text', text: 'Missing controls requiring post-hoc audit completion: ', marks: [{ type: 'strong' }] },
          {
            type: 'text',
            text:
              evaluation.missingItems.length > 0
                ? evaluation.missingItems.join(', ')
                : 'Re-seal required',
          },
        ],
      },
    ],
  };
}

export function createWaiverMonitor({ jiraService, storageService }) {
  async function monitorExpiredWaivers(_event = {}) {
    const entries = await storageService.getActiveWaiverIndex();
    const nowMs = Date.now();
    const dueEntries = (entries || [])
      .filter((entry) => {
        const expMs = Date.parse(entry?.expiresAt);
        return entry?.issueKey && (!Number.isFinite(expMs) || nowMs >= expMs);
      })
      .slice(0, MAX_WAIVERS_PER_RUN);

    const notifiedIssues = [];

    for (const entry of dueEntries) {
      let issue;
      let remoteLinks;
      try {
        ({ issue, remoteLinks } = await jiraService.getIssueWithLinksAsApp(entry.issueKey));
      } catch {
        // Issue deleted or inaccessible — prune stale entry cleanly
        await storageService.markWaiverExpiryNotified(entry.issueKey, entry.waiverId);
        continue;
      }

      const issueKey = String(issue?.key || entry.issueKey).toUpperCase();
      const storedRecord = await storageService.getIssueRecord(issueKey);
      const waiver = storedRecord.waiver;

      if (
        !waiver ||
        waiver.id !== entry.waiverId ||
        waiver.revokedAt ||
        waiver.expiredNotifiedAt
      ) {
        await storageService.markWaiverExpiryNotified(issueKey, entry.waiverId);
        continue;
      }

      const projectKey =
        issue?.fields?.project?.key || entry.projectKey || deriveProjectKeyFromIssue(issueKey);
      const projectConfig = await storageService.getProjectConfig(projectKey);
      const evaluation = evaluateCompliance({
        issue,
        remoteLinks,
        storedRecord,
        frameworkId: projectConfig.frameworkId,
        policy: projectConfig.policy,
        now: nowMs,
      });

      if (typeof jiraService.syncIssueComplianceProperty === 'function') {
        await jiraService.syncIssueComplianceProperty(issueKey, evaluation, { asApp: true });
      }

      if (!evaluation.waiverActive && evaluation.waiverExpired) {
        const adf = buildWaiverExpiredAdf(evaluation, waiver);
        await jiraService.postAuditCommentAsApp(issueKey, adf);
        await storageService.markWaiverExpiryNotified(issueKey, waiver.id);
        notifiedIssues.push(issueKey);
      }
    }

    return {
      checked: entries?.length || 0,
      expiredCount: dueEntries.length,
      notifiedIssues,
    };
  }

  return { monitorExpiredWaivers };
}

const defaultMonitor = createWaiverMonitor({
  jiraService: defaultJiraService,
  storageService: defaultStorageService,
});

export const monitorExpiredWaivers = defaultMonitor.monitorExpiredWaivers;
