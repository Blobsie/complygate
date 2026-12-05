import React, { useCallback, useEffect, useState } from 'react';
import ForgeReconciler, {
  Badge,
  BarChart,
  Box,
  Button,
  CodeBlock,
  DonutChart,
  DynamicTable,
  Heading,
  Inline,
  Label,
  Lozenge,
  SectionMessage,
  Select,
  Spinner,
  Stack,
  Tab,
  TabList,
  TabPanel,
  Tabs,
  Text,
  Textfield,
  Toggle,
} from '@forge/react';
import { invoke } from '@forge/bridge';

const VERDICT_APPEARANCE = {
  READY_TO_SHIP: 'success',
  WAIVED: 'inprogress',
  CONDITIONAL_REVIEW: 'moved',
  BLOCKED: 'removed',
};

const RISK_APPEARANCE = {
  LOW: 'success',
  MEDIUM: 'inprogress',
  HIGH: 'moved',
  CRITICAL: 'removed',
};

const RISK_SORT_KEY = {
  LOW: '1-LOW',
  MEDIUM: '2-MEDIUM',
  HIGH: '3-HIGH',
  CRITICAL: '4-CRITICAL',
};

const VERDICT_SORT_KEY = {
  BLOCKED: '1-BLOCKED',
  CONDITIONAL_REVIEW: '2-CONDITIONAL_REVIEW',
  WAIVED: '3-WAIVED',
  READY_TO_SHIP: '4-READY_TO_SHIP',
};

const VERDICT_COLOR_MAP = {
  READY_TO_SHIP: '#00875A',
  WAIVED: '#0052CC',
  CONDITIONAL_REVIEW: '#FFAB00',
  BLOCKED: '#DE350B',
};

const VERDICT_FILTER_OPTIONS = [
  { label: 'All Verdicts', value: 'ALL' },
  { label: 'Blocked Only', value: 'BLOCKED' },
  { label: 'Conditional Review Only', value: 'CONDITIONAL_REVIEW' },
  { label: 'Waived Only', value: 'WAIVED' },
  { label: 'Ready to Ship Only', value: 'READY_TO_SHIP' },
  { label: 'Drift Alerts Only', value: 'DRIFT' },
];

const RISK_FILTER_OPTIONS = [
  { label: 'All Risk Tiers', value: 'ALL' },
  { label: 'CRITICAL', value: 'CRITICAL' },
  { label: 'HIGH', value: 'HIGH' },
  { label: 'MEDIUM', value: 'MEDIUM' },
  { label: 'LOW', value: 'LOW' },
];

const MIN_SCORE_OPTIONS = [
  { label: '75 / 100 (Standard)', value: 75 },
  { label: '80 / 100 (Balanced)', value: 80 },
  { label: '85 / 100 (Regulated Default)', value: 85 },
  { label: '90 / 100 (High Assurance)', value: 90 },
];

const EXPORT_FORMAT_OPTIONS = [
  { label: 'RFC-4180 CSV (Workpaper Table)', value: 'CSV' },
  { label: 'Release Sign-Off Report (Markdown)', value: 'MARKDOWN' },
  { label: 'Auditor Verification Bundle (JSON)', value: 'JSON' },
];

const MCP_SKILL_SNIPPET = `---
name: complygate-mcp
description: Pre-merge and release compliance workflow using the ComplyGate Atlassian Forge MCP server (rovo:mcp) to verify SOC 2 CC8.1, HIPAA, and ISO 27001 A.8.32 gates on Jira issues.
allowed-tools: evaluate-change-gate record-compliance-evidence scan-project-compliance generate-audit-pack verify-audit-trail draft-remediation-plan
---
1. Call \`evaluate-change-gate\` with { issueKey } (or \`draft-remediation-plan\` for rollback templates).
2. Run tests/SAST, then call \`record-compliance-evidence\` with CI_TEST / SECURITY_SCAN.
3. Verify no SoD violation, expired waiver, or missing rollback plan.
4. On release, call \`generate-audit-pack\` to seal SHA-256 chain & comment on Jira.
5. Audit integrity anytime via \`verify-audit-trail\`.`;

function ProjectPageApp() {
  const [data, setData] = useState(null);
  const [webhookSetup, setWebhookSetup] = useState(null);
  const [revealedSecret, setRevealedSecret] = useState('');
  const [loading, setLoading] = useState(true);
  const [updating, setUpdating] = useState(false);
  const [error, setError] = useState('');
  const [verdictFilter, setVerdictFilter] = useState(VERDICT_FILTER_OPTIONS[0]);
  const [riskFilter, setRiskFilter] = useState(RISK_FILTER_OPTIONS[0]);
  const [searchQuery, setSearchQuery] = useState('');
  const [exportFormat, setExportFormat] = useState(EXPORT_FORMAT_OPTIONS[0]);

  const loadDashboard = useCallback(async () => {
    setLoading(true);
    setError('');
    try {
      const res = await invoke('getProjectDashboard');
      setData(res);
      try {
        const wh = await invoke('getCiWebhookSetup', { projectKey: res?.projectKey });
        setWebhookSetup(wh);
      } catch {
        setWebhookSetup(null);
      }
    } catch (err) {
      setError(err?.message || 'Failed to load project compliance dashboard.');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadDashboard();
  }, [loadDashboard]);

  const handleFrameworkChange = async (option) => {
    setUpdating(true);
    setError('');
    try {
      await invoke('updateProjectFramework', {
        projectKey: data?.projectKey,
        frameworkId: option.value,
      });
      await loadDashboard();
    } catch (err) {
      setError(err?.message || 'Failed to update project framework.');
    } finally {
      setUpdating(false);
    }
  };

  const handlePolicyPatch = async (patch) => {
    setUpdating(true);
    setError('');
    try {
      await invoke('updateProjectPolicy', {
        projectKey: data?.projectKey,
        policy: patch,
      });
      await loadDashboard();
    } catch (err) {
      setError(err?.message || 'Failed to update governance policy.');
    } finally {
      setUpdating(false);
    }
  };

  const handleRotateWebhookSecret = async () => {
    setUpdating(true);
    setError('');
    try {
      const res = await invoke('rotateCiWebhookSecret', { projectKey: data?.projectKey });
      setWebhookSetup(res);
      setRevealedSecret(res?.newSecret || '');
    } catch (err) {
      setError(err?.message || 'Failed to rotate CI/CD webhook secret.');
    } finally {
      setUpdating(false);
    }
  };

  if (loading && !data) {
    return (
      <Box padding="space.300">
        <Inline space="space.100" alignBlock="center">
          <Spinner size="large" />
          <Text>Scanning project compliance readiness...</Text>
        </Inline>
      </Box>
    );
  }

  if (!data) {
    return (
      <Box padding="space.300">
        <SectionMessage appearance="error" title="ComplyGate Dashboard Error">
          <Text>{error || 'Unable to load Jira project compliance center.'}</Text>
        </SectionMessage>
      </Box>
    );
  }

  const frameworkOptions = data.frameworks.map((fw) => ({
    label: `${fw.standardCode} — ${fw.name}`,
    value: fw.id,
  }));
  const activeFramework =
    frameworkOptions.find((o) => o.value === data.frameworkId) || frameworkOptions[0];

  const tableHead = {
    cells: [
      { key: 'issueKey', content: 'Issue', isSortable: true },
      { key: 'summary', content: 'Summary' },
      { key: 'risk', content: 'Risk', isSortable: true },
      { key: 'score', content: 'Score', isSortable: true },
      { key: 'verdict', content: 'Verdict', isSortable: true },
      { key: 'gaps', content: 'Missing Controls' },
      { key: 'seal', content: 'Seal Hash' },
    ],
  };

  const normalizedQuery = searchQuery.trim().toLowerCase();
  const filteredIssues = data.issues.filter((row) => {
    if (verdictFilter.value === 'DRIFT') {
      if (!row.driftDetected && (row.driftCount || 0) === 0) return false;
    } else if (verdictFilter.value !== 'ALL' && row.verdict !== verdictFilter.value) {
      return false;
    }
    if (riskFilter.value !== 'ALL' && row.riskLevel !== riskFilter.value) {
      return false;
    }
    if (normalizedQuery) {
      const hay = `${row.issueKey || ''} ${row.summary || ''}`.toLowerCase();
      if (!hay.includes(normalizedQuery)) return false;
    }
    return true;
  });

  const tableRows = filteredIssues.map((row) => {
    const missingText =
      row.missingItems.length > 0 ? row.missingItems.join(', ') : 'All controls passed';
    const hasDrift = Boolean(row.driftDetected || row.driftCount > 0);
    return {
      key: row.issueKey,
      cells: [
        { key: row.issueKey, content: <Text weight="semibold">{row.issueKey}</Text> },
        { key: `${row.issueKey}-s`, content: row.summary },
        {
          key: RISK_SORT_KEY[row.riskLevel] || '0-UNKNOWN',
          content: (
            <Lozenge appearance={RISK_APPEARANCE[row.riskLevel] || 'default'}>
              {row.riskLevel}
            </Lozenge>
          ),
        },
        { key: row.score, content: `${row.score}/100` },
        {
          key: VERDICT_SORT_KEY[row.verdict] || '0-UNKNOWN',
          content: (
            <Inline space="space.075" alignBlock="center" shouldWrap>
              <Lozenge appearance={VERDICT_APPEARANCE[row.verdict] || 'default'} isBold>
                {row.verdict}
              </Lozenge>
              {row.waiverExpired && (
                <Lozenge appearance="removed">WAIVER EXPIRED</Lozenge>
              )}
            </Inline>
          ),
        },
        {
          key: `${row.issueKey}-g`,
          content: row.sodViolation ? (
            <Inline space="space.075" alignBlock="center" shouldWrap>
              <Lozenge appearance="removed" isBold>
                SoD VIOLATION
              </Lozenge>
              <Text>{missingText}</Text>
            </Inline>
          ) : (
            missingText
          ),
        },
        {
          key: `${row.issueKey}-h`,
          content: hasDrift ? (
            <Inline space="space.075" alignBlock="center" shouldWrap>
              <Lozenge appearance="moved" isBold>
                DRIFT
              </Lozenge>
              <Text>{row.latestSealHash ? `${row.latestSealHash}...` : 'Stale'}</Text>
            </Inline>
          ) : row.latestSealHash ? (
            `${row.latestSealHash}...`
          ) : (
            'Unsealed'
          ),
        },
      ],
    };
  });

  const nonZeroVerdicts = (data.verdictDistribution || []).filter((v) => v.count > 0);
  const verdictColors = nonZeroVerdicts.map((v) => VERDICT_COLOR_MAP[v.key] || '#42526E');
  const activePolicy = data.policy || {
    minPassingScore: 85,
    requireDualSignOffOnCritical: false,
    requireSealBeforeDone: false,
    strictWorkflowGate: false,
    sandboxModeEnabled: true,
  };
  const isAdmin = data.isProjectAdmin !== false;
  const currentMinScoreOption =
    MIN_SCORE_OPTIONS.find((o) => o.value === activePolicy.minPassingScore) ||
    MIN_SCORE_OPTIONS[2];
  const webhookUrlDisplay =
    webhookSetup?.webhookUrl ||
    (isAdmin ? '<deploy-app-to-generate-webtrigger-url>' : '<Project Admin Only>');
  const ciSnippet = `curl -X POST "${webhookUrlDisplay}" \\
  -H "Content-Type: application/json" \\
  -H "x-complygate-secret: YOUR_COMPLYGATE_WEBHOOK_SECRET" \\
  -d '{
    "issueKey": "${data.projectKey}-1",
    "evidenceType": "CI_TEST",
    "summary": "GitHub Actions CI passed (148/148 tests, 0 CVEs)",
    "commitSha": "a1b2c3d4e5f6",
    "referenceUrl": "https://github.com/org/repo/actions/runs/12345",
    "source": "GITHUB_ACTIONS"
  }'`;

  return (
    <Box padding="space.300">
      <Stack space="space.250">
        <Inline spread="space-between" alignBlock="center">
          <Stack space="space.050">
            <Heading size="large">ComplyGate Compliance Center — {data.projectKey}</Heading>
            <Text>
              Automated SOC 2 CC8.1, HIPAA & ISO 27001 A.8.32 release gating for regulated teams.
            </Text>
          </Stack>
          <Button appearance="primary" isDisabled={updating || loading} onClick={loadDashboard}>
            Rescan Project
          </Button>
        </Inline>

        {error && (
          <SectionMessage appearance="error" title="Error">
            <Text>{error}</Text>
          </SectionMessage>
        )}

        <Box padding="space.200" backgroundColor="elevation.surface.sunken">
          <Inline spread="space-between" alignBlock="center" shouldWrap>
            <Inline space="space.300" shouldWrap>
              <Stack space="space.050">
                <Text>Issues Scanned</Text>
                <Badge max={100} appearance="primary">
                  {data.stats.total}
                </Badge>
              </Stack>
              <Stack space="space.050">
                <Text>Average Score</Text>
                <Badge max={100} appearance="added">
                  {data.stats.averageScore}
                </Badge>
              </Stack>
              <Stack space="space.050">
                <Text>Ready to Ship</Text>
                <Badge max={100} appearance="success">
                  {data.stats.readyCount}
                </Badge>
              </Stack>
              <Stack space="space.050">
                <Text>Conditional</Text>
                <Badge max={100} appearance="warning">
                  {data.stats.conditionalCount}
                </Badge>
              </Stack>
              <Stack space="space.050">
                <Text>Blocked</Text>
                <Badge max={100} appearance="removed">
                  {data.stats.blockedCount}
                </Badge>
              </Stack>
              {(data.stats.waivedCount || 0) > 0 && (
                <Stack space="space.050">
                  <Text>Waived</Text>
                  <Badge max={100} appearance="primaryInverted">
                    {data.stats.waivedCount}
                  </Badge>
                </Stack>
              )}
              <Stack space="space.050">
                <Text>Drift Alerts</Text>
                <Badge max={100} appearance="important">
                  {data.stats.driftAlertCount || 0}
                </Badge>
              </Stack>
            </Inline>

            <Box>
              <Label labelFor="project-fw-select">Active Standard</Label>
              <Select
                id="project-fw-select"
                options={frameworkOptions}
                value={activeFramework}
                isDisabled={updating || !isAdmin}
                onChange={handleFrameworkChange}
              />
            </Box>
          </Inline>
        </Box>

        <Tabs id="complygate-project-tabs">
          <TabList>
            <Tab>Release Readiness Backlog ({filteredIssues.length}/{data.issues.length})</Tab>
            <Tab>Executive Analytics</Tab>
            <Tab>Auditor Export Suite</Tab>
            <Tab>Policy & CI/CD Webhook</Tab>
            <Tab>MCP & Rovo Agent Setup</Tab>
          </TabList>

          <TabPanel>
            <Stack space="space.150">
              <Inline space="space.200" alignBlock="end" shouldWrap>
                <Box>
                  <Label labelFor="filter-search">Search Issue / Summary</Label>
                  <Textfield
                    id="filter-search"
                    placeholder="e.g. FIN-12 or payment"
                    value={searchQuery}
                    onChange={(e) => setSearchQuery(e?.target?.value ?? '')}
                  />
                </Box>
                <Box>
                  <Label labelFor="filter-verdict">Filter Verdict / Drift</Label>
                  <Select
                    id="filter-verdict"
                    options={VERDICT_FILTER_OPTIONS}
                    value={verdictFilter}
                    onChange={(opt) => setVerdictFilter(opt)}
                  />
                </Box>
                <Box>
                  <Label labelFor="filter-risk">Filter Risk Tier</Label>
                  <Select
                    id="filter-risk"
                    options={RISK_FILTER_OPTIONS}
                    value={riskFilter}
                    onChange={(opt) => setRiskFilter(opt)}
                  />
                </Box>
                <Text>{`Showing ${filteredIssues.length} of ${data.issues.length} issue(s)`}</Text>
              </Inline>

              <DynamicTable
                head={tableHead}
                rows={tableRows}
                rowsPerPage={10}
                emptyView={<Text>No issues match the current filters.</Text>}
              />

              <Box padding="space.150" backgroundColor="elevation.surface.sunken">
                <Stack space="space.075">
                  <Heading size="xsmall">Native Jira JQL Quick Queries (jira:entityProperty)</Heading>
                  <Text>
                    Filter ComplyGate readiness natively across Jira Issue Search & Boards:
                  </Text>
                  <CodeBlock
                    language="text"
                    text={`complygateVerdict = "BLOCKED"\ncomplygateDrift = "true"\ncomplygateWaived = "true"\ncomplygateScore < 85 AND complygateRisk = "CRITICAL"`}
                  />
                </Stack>
              </Box>
            </Stack>
          </TabPanel>

          <TabPanel>
            {data.stats.total === 0 ? (
              <SectionMessage appearance="information" title="No issues scanned yet">
                <Text>
                  Create at least one issue in this Jira project and click "Rescan Project" to
                  render release verdict and control pass-rate charts.
                </Text>
              </SectionMessage>
            ) : (
              <Stack space="space.250">
                <Inline space="space.200" shouldWrap>
                  <Box padding="space.150">
                    <DonutChart
                      title="Release Verdict Distribution"
                      subtitle={`${data.stats.total} evaluated issue(s)`}
                      data={nonZeroVerdicts}
                      valueAccessor="count"
                      labelAccessor="verdict"
                      colorAccessor="key"
                      showMarkLabels={true}
                      height={280}
                      colorPalette={verdictColors}
                    />
                  </Box>
                  <Box padding="space.150">
                    <BarChart
                      title="Control Pass Rate (%)"
                      subtitle="Percentage of scanned issues passing each gate"
                      data={data.controlPassRates || []}
                      xAccessor="control"
                      yAccessor="passRate"
                      colorAccessor="control"
                      height={280}
                    />
                  </Box>
                </Inline>
              </Stack>
            )}
          </TabPanel>

          <TabPanel>
            <Stack space="space.150">
              <SectionMessage
                appearance="information"
                title="SOC 2 / HIPAA / ISO 27001 Multi-Format Auditor Export Suite"
              >
                <Text>
                  Switch between formula-safe RFC-4180 CSV, Executive Markdown Release Sign-Off
                  Report, and structured JSON verification bundle for external audit workpapers.
                </Text>
              </SectionMessage>
              <Box>
                <Label labelFor="export-format-select">Export Format</Label>
                <Select
                  id="export-format-select"
                  options={EXPORT_FORMAT_OPTIONS}
                  value={exportFormat}
                  onChange={(opt) => setExportFormat(opt)}
                />
              </Box>
              {exportFormat.value === 'CSV' && (
                <CodeBlock
                  language="text"
                  text={
                    data.projectCsv ||
                    'IssueKey,Summary,RiskLevel,Score,Verdict,MissingControls,SealHash'
                  }
                />
              )}
              {exportFormat.value === 'MARKDOWN' && (
                <CodeBlock
                  language="markdown"
                  text={data.projectMarkdown || '# ComplyGate Release Sign-Off Report'}
                />
              )}
              {exportFormat.value === 'JSON' && (
                <CodeBlock
                  language="json"
                  text={data.projectAuditJson || '{}'}
                />
              )}
            </Stack>
          </TabPanel>

          <TabPanel>
            <Stack space="space.200">
              {!isAdmin && (
                <SectionMessage
                  appearance="information"
                  title="Read-Only Governance View (Project Admin Required)"
                >
                  <Text>
                    Jira Project Administrator permission (ADMINISTER_PROJECTS) is required to modify
                    compliance standards, governance policies, or CI/CD webhook secrets.
                  </Text>
                </SectionMessage>
              )}

              <Box padding="space.200" backgroundColor="elevation.surface.sunken">
                <Stack space="space.150">
                  <Heading size="small">Project Governance Policy (Policy-as-Code)</Heading>
                  <Text>
                    Customize release gate thresholds and Separation of Duties rules enforced by
                    the Issue Panel, Workflow Validator, and Rovo/MCP checks for {data.projectKey}.
                  </Text>
                  <Box>
                    <Label labelFor="policy-min-score">Minimum Passing Score (READY_TO_SHIP)</Label>
                    <Select
                      id="policy-min-score"
                      options={MIN_SCORE_OPTIONS}
                      value={currentMinScoreOption}
                      isDisabled={updating || !isAdmin}
                      onChange={(opt) => handlePolicyPatch({ minPassingScore: opt.value })}
                    />
                  </Box>
                  <Toggle
                    id="policy-dual-sod"
                    label="Require Dual Peer Sign-Off on CRITICAL Changes (4-Eyes Control)"
                    isChecked={Boolean(activePolicy.requireDualSignOffOnCritical)}
                    isDisabled={updating || !isAdmin}
                    onChange={(e) =>
                      handlePolicyPatch({
                        requireDualSignOffOnCritical:
                          typeof e === 'boolean' ? e : Boolean(e?.target?.checked),
                      })
                    }
                  />
                  <Toggle
                    id="policy-require-seal"
                    label="Require Valid SHA-256 Seal Before Workflow Done"
                    isChecked={Boolean(activePolicy.requireSealBeforeDone)}
                    isDisabled={updating || !isAdmin}
                    onChange={(e) =>
                      handlePolicyPatch({
                        requireSealBeforeDone:
                          typeof e === 'boolean' ? e : Boolean(e?.target?.checked),
                      })
                    }
                  />
                  <Toggle
                    id="policy-strict-gate"
                    label="Strict Workflow Gate (Block CONDITIONAL_REVIEW Transitions)"
                    isChecked={Boolean(activePolicy.strictWorkflowGate)}
                    isDisabled={updating || !isAdmin}
                    onChange={(e) =>
                      handlePolicyPatch({
                        strictWorkflowGate:
                          typeof e === 'boolean' ? e : Boolean(e?.target?.checked),
                      })
                    }
                  />
                  <Toggle
                    id="policy-sandbox-mode"
                    label="Enable Judge Sandbox (Demo Helpers — disable for Production Mode)"
                    isChecked={activePolicy.sandboxModeEnabled !== false}
                    isDisabled={updating || !isAdmin}
                    onChange={(e) =>
                      handlePolicyPatch({
                        sandboxModeEnabled:
                          typeof e === 'boolean' ? e : Boolean(e?.target?.checked),
                      })
                    }
                  />
                </Stack>
              </Box>

              <Box padding="space.200" backgroundColor="elevation.surface.sunken">
                <Stack space="space.150">
                  <Inline spread="space-between" alignBlock="center" shouldWrap>
                    <Stack space="space.050">
                      <Heading size="small">Inbound CI/CD Evidence Webhook (Forge Webtrigger)</Heading>
                      <Text>
                        Stream CI test & SAST scan results from GitHub Actions, Bitbucket Pipelines,
                        or GitLab CI directly into Jira issues using encrypted @forge/kvs secrets.
                      </Text>
                    </Stack>
                    <Button
                      appearance="primary"
                      isDisabled={updating || !isAdmin}
                      onClick={handleRotateWebhookSecret}
                    >
                      {webhookSetup?.configured
                        ? 'Rotate Webhook Secret'
                        : 'Generate Webhook Secret'}
                    </Button>
                  </Inline>

                  <Inline space="space.100" alignBlock="center" shouldWrap>
                    <Text weight="semibold">Secret Status:</Text>
                    <Lozenge appearance={webhookSetup?.configured ? 'success' : 'moved'}>
                      {webhookSetup?.configured
                        ? `Configured (${webhookSetup.secretPreview})`
                        : 'Not Configured'}
                    </Lozenge>
                  </Inline>

                  {revealedSecret && (
                    <SectionMessage
                      appearance="warning"
                      title="Copy Your New CI/CD Webhook Secret Now"
                    >
                      <Stack space="space.100">
                        <Text>
                          This secret is stored encrypted in Forge KVS and will not be shown in
                          full again. Store it as COMPLYGATE_WEBHOOK_SECRET in your CI runner:
                        </Text>
                        <CodeBlock language="text" text={revealedSecret} />
                      </Stack>
                    </SectionMessage>
                  )}

                  <Heading size="xsmall">GitHub Actions / cURL Example</Heading>
                  <CodeBlock language="bash" text={ciSnippet} />
                </Stack>
              </Box>
            </Stack>
          </TabPanel>

          <TabPanel>
            <Stack space="space.200">
              <SectionMessage
                appearance="information"
                title="Atlassian MCP Server (rovo:mcp) & Rovo Agent Integration"
              >
                <Text>
                  ComplyGate exposes six typed Forge actions to both Rovo Chat and external MCP
                  coding agents (Cursor, Claude Desktop, Antigravity): evaluate-change-gate,
                  record-compliance-evidence, scan-project-compliance, generate-audit-pack,
                  verify-audit-trail, and draft-remediation-plan.
                </Text>
              </SectionMessage>
              <Heading size="small">Open-Source Agent Skill (skills/complygate-mcp/SKILL.md)</Heading>
              <CodeBlock language="markdown" text={MCP_SKILL_SNIPPET} />
            </Stack>
          </TabPanel>
        </Tabs>
      </Stack>
    </Box>
  );
}

ForgeReconciler.render(
  <React.StrictMode>
    <ProjectPageApp />
  </React.StrictMode>
);
