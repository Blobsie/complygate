import { asApp, asUser, route } from '@forge/api';
import { validateIssueKey, validateProjectKey } from '../core/complianceEngine.js';

const ISSUE_FIELDS =
  'summary,description,priority,labels,status,assignee,reporter,creator,issuelinks,comment,project';

async function parseJsonResponse(res, label) {
  if (!res.ok) {
    const bodyText = await res.text();
    throw new Error(`Jira API ${label} failed (${res.status}): ${bodyText}`);
  }
  return res.json();
}

export async function getCurrentUser() {
  const res = await asUser().requestJira(route`/rest/api/3/myself`);
  return parseJsonResponse(res, 'GET /myself');
}

export async function getIssueWithLinks(issueKey) {
  return fetchIssueWithLinks(asUser(), issueKey);
}

export async function getIssueWithLinksAsApp(issueKeyOrId) {
  return fetchIssueWithLinks(asApp(), issueKeyOrId);
}

export async function getRemoteLinks(issueKeyOrId, client = asUser()) {
  const key = String(issueKeyOrId || '').trim();
  if (!key) return [];
  try {
    const linksRes = await client.requestJira(
      route`/rest/api/3/issue/${key}/remotelink`
    );
    if (linksRes.ok) {
      const data = await linksRes.json();
      return Array.isArray(data) ? data : [];
    }
  } catch {
    return [];
  }
  return [];
}

export async function getRemoteLinksBatch(issueKeys = [], concurrency = 5) {
  const result = new Map();
  const keys = issueKeys.filter(Boolean);
  const client = asUser();
  for (let i = 0; i < keys.length; i += concurrency) {
    const batch = keys.slice(i, i + concurrency);
    const entries = await Promise.all(
      batch.map(async (key) => [key, await getRemoteLinks(key, client)])
    );
    for (const [key, links] of entries) {
      result.set(key, links);
    }
  }
  return result;
}

async function fetchIssueWithLinks(client, issueKeyOrId) {
  const key = String(issueKeyOrId || '').trim();
  if (!key) {
    throw new Error('issueKey is required');
  }

  const issueRes = await client.requestJira(
    route`/rest/api/3/issue/${key}?fields=${ISSUE_FIELDS}`
  );
  const issue = await parseJsonResponse(issueRes, `GET /issue/${key}`);
  const remoteLinks = await getRemoteLinks(key, client);

  return { issue, remoteLinks };
}

export async function searchProjectIssues(projectKey, maxResults = 25) {
  const key = validateProjectKey(projectKey);

  const jql = `project = "${key}" ORDER BY updated DESC`;
  const res = await asUser().requestJira(route`/rest/api/3/search/jql`, {
    method: 'POST',
    headers: {
      Accept: 'application/json',
      'Content-Type': 'application/json',
    },
    body: JSON.stringify({
      jql,
      maxResults,
      fields: ISSUE_FIELDS.split(','),
    }),
  });

  const data = await parseJsonResponse(res, `POST /search/jql (${key})`);
  return Array.isArray(data?.issues) ? data.issues : [];
}

export async function postAuditComment(issueKey, adfBody, client = asUser()) {
  const key = String(issueKey || '').trim().toUpperCase();
  if (!key) {
    throw new Error('issueKey is required');
  }

  const res = await client.requestJira(route`/rest/api/3/issue/${key}/comment`, {
    method: 'POST',
    headers: {
      Accept: 'application/json',
      'Content-Type': 'application/json',
    },
    body: JSON.stringify({ body: adfBody }),
  });

  return parseJsonResponse(res, `POST /issue/${key}/comment`);
}

export async function postAuditCommentAsApp(issueKey, adfBody) {
  return postAuditComment(issueKey, adfBody, asApp());
}

export async function checkProjectAdmin(projectKey) {
  let key;
  try {
    key = validateProjectKey(projectKey);
  } catch {
    return false;
  }
  try {
    const res = await asUser().requestJira(
      route`/rest/api/3/mypermissions?projectKey=${key}&permissions=ADMINISTER_PROJECTS,ADMINISTER`,
      { headers: { Accept: 'application/json' } }
    );
    if (!res.ok) return false;
    const data = await res.json();
    return Boolean(
      data?.permissions?.ADMINISTER_PROJECTS?.havePermission ||
        data?.permissions?.ADMINISTER?.havePermission
    );
  } catch {
    return false;
  }
}

export async function assertProjectAdmin(
  projectKey,
  actionLabel = 'modify governance settings'
) {
  const allowed = await checkProjectAdmin(projectKey);
  if (!allowed) {
    throw new Error(
      `Jira Administrator or Project Administrator permission is required to ${actionLabel}.`
    );
  }
}

/**
 * Syncs ComplyGate compliance metadata to a Jira issue entity property for native JQL search.
 * Best-effort: returns { synced: boolean } and never disrupts primary mutations.
 */
export async function syncIssueComplianceProperty(
  issueKey,
  evaluation,
  { asApp: useApp = false } = {}
) {
  let safeKey;
  try {
    safeKey = validateIssueKey(issueKey);
  } catch {
    return { synced: false };
  }

  try {
    const client = useApp ? asApp() : asUser();
    const payload = {
      verdict: String(evaluation?.verdict || 'BLOCKED'),
      score: Number(evaluation?.score || 0),
      riskLevel: String(evaluation?.riskLevel || 'MEDIUM'),
      frameworkId: String(evaluation?.framework?.id || 'SOC2_CC8_1'),
      driftDetected: evaluation?.driftDetected ? 'true' : 'false',
      waived: evaluation?.waiverActive ? 'true' : 'false',
      updatedAt: new Date().toISOString(),
    };

    const res = await client.requestJira(
      route`/rest/api/3/issue/${safeKey}/properties/complygate.status`,
      {
        method: 'PUT',
        headers: {
          Accept: 'application/json',
          'Content-Type': 'application/json',
        },
        body: JSON.stringify(payload),
      }
    );
    return { synced: Boolean(res?.ok) };
  } catch {
    return { synced: false };
  }
}
