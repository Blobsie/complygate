import React, { useCallback, useEffect, useState } from 'react';
import ForgeReconciler, {
  Badge,
  Box,
  Button,
  DonutChart,
  DynamicTable,
  Heading,
  Inline,
  Label,
  Lozenge,
  SectionMessage,
  Spinner,
  Stack,
  Text,
  Textfield,
  useProductContext,
} from '@forge/react';
import { invoke, view } from '@forge/bridge';

const VERDICT_APPEARANCE = {
  READY_TO_SHIP: 'success',
  WAIVED: 'inprogress',
  CONDITIONAL_REVIEW: 'moved',
  BLOCKED: 'removed',
};

const VERDICT_COLOR_MAP = {
  READY_TO_SHIP: '#00875A',
  WAIVED: '#0052CC',
  CONDITIONAL_REVIEW: '#FFAB00',
  BLOCKED: '#DE350B',
};

const RISK_APPEARANCE = {
  LOW: 'success',
  MEDIUM: 'inprogress',
  HIGH: 'moved',
  CRITICAL: 'removed',
};

const PROJECT_KEY_RE = /^[A-Z][A-Z0-9_]{0,29}$/;

function GadgetEditView({ initialProjectKey }) {
  const [projectKey, setProjectKey] = useState(initialProjectKey || '');
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState('');

  const handleSave = async () => {
    const normalized = String(projectKey || '').trim().toUpperCase();
    if (!PROJECT_KEY_RE.test(normalized)) {
      setError('Enter a valid Jira Project Key (e.g., FIN or FIN_OPS).');
      return;
    }
    setSaving(true);
    setError('');
    try {
      await view.submit({ projectKey: normalized });
    } catch (err) {
      setError(err?.message || 'Failed to save gadget configuration.');
      setSaving(false);
    }
  };

  return (
    <Box padding="space.200">
      <Stack space="space.150">
        <Heading size="small">Configure ComplyGate Dashboard Gadget</Heading>
        {error && (
          <SectionMessage appearance="error" title="Invalid Configuration">
            <Text>{error}</Text>
          </SectionMessage>
        )}
        <Box>
          <Label labelFor="gadget-project-key">Jira Project Key</Label>
          <Textfield
            id="gadget-project-key"
            placeholder="e.g. FIN"
            value={projectKey}
            onChange={(e) => setProjectKey(e?.target?.value ?? '')}
          />
        </Box>
        <Inline space="space.100">
          <Button appearance="primary" isDisabled={saving} onClick={handleSave}>
            {saving ? 'Saving...' : 'Save Configuration'}
          </Button>
          <Button appearance="subtle" isDisabled={saving} onClick={() => view.close().catch(() => {})}>
            Cancel
          </Button>
        </Inline>
      </Stack>
    </Box>
  );
}

function GadgetDashboardView({ projectKey }) {
  const [data, setData] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  const loadData = useCallback(async () => {
    if (!projectKey) {
      setLoading(false);
      return;
    }
    setLoading(true);
    setError('');
    try {
      const res = await invoke('getProjectDashboard', { projectKey });
      setData(res);
    } catch (err) {
      setError(err?.message || `Failed to scan project ${projectKey}.`);
    } finally {
      setLoading(false);
    }
  }, [projectKey]);

  useEffect(() => {
    loadData();
  }, [loadData]);

  if (!projectKey) {
    return (
      <Box padding="space.200">
        <SectionMessage
          appearance="information"
          title="ComplyGate Gadget Not Configured"
        >
          <Text>
            Open the gadget menu (...) and choose Edit to select a Jira Project Key (for example,
            FIN) to track release readiness and blocked compliance changes.
          </Text>
        </SectionMessage>
      </Box>
    );
  }

  if (loading && !data) {
    return (
      <Box padding="space.200">
        <Inline space="space.100" alignBlock="center">
          <Spinner size="medium" />
          <Text>{`Loading release readiness for ${projectKey}...`}</Text>
        </Inline>
      </Box>
    );
  }

  if (!data) {
    return (
      <Box padding="space.200">
        <SectionMessage appearance="error" title="ComplyGate Gadget Error">
          <Text>{error || 'Unable to load release readiness summary.'}</Text>
        </SectionMessage>
      </Box>
    );
  }

  const activeFramework = (data.frameworks || []).find((fw) => fw.id === data.frameworkId);
  const nonZeroVerdicts = (data.verdictDistribution || []).filter((v) => v.count > 0);
  const verdictColors = nonZeroVerdicts.map((v) => VERDICT_COLOR_MAP[v.key] || '#42526E');
  const attentionRows = (data.issues || [])
    .filter(
      (r) =>
        r.verdict === 'BLOCKED' ||
        r.driftDetected ||
        (r.driftCount || 0) > 0 ||
        r.waiverExpired
    )
    .slice(0, 5);

  const tableHead = {
    cells: [
      { key: 'issue', content: 'Issue' },
      { key: 'risk', content: 'Risk' },
      { key: 'score', content: 'Score' },
      { key: 'verdict', content: 'Status' },
    ],
  };

  const tableRows = attentionRows.map((row) => ({
    key: row.issueKey,
    cells: [
      { key: `${row.issueKey}-k`, content: <Text weight="semibold">{row.issueKey}</Text> },
      {
        key: `${row.issueKey}-r`,
        content: (
          <Lozenge appearance={RISK_APPEARANCE[row.riskLevel] || 'default'}>
            {row.riskLevel || 'MEDIUM'}
          </Lozenge>
        ),
      },
      { key: `${row.issueKey}-s`, content: `${row.score}/100` },
      {
        key: `${row.issueKey}-v`,
        content: (
          <Inline space="space.075" alignBlock="center" shouldWrap>
            <Lozenge appearance={VERDICT_APPEARANCE[row.verdict] || 'default'} isBold>
              {row.verdict}
            </Lozenge>
            {(row.driftDetected || (row.driftCount || 0) > 0) && (
              <Lozenge appearance="moved">DRIFT</Lozenge>
            )}
            {row.waiverExpired && (
              <Lozenge appearance="removed">EXPIRED WAIVER</Lozenge>
            )}
          </Inline>
        ),
      },
    ],
  }));

  return (
    <Box padding="space.200">
      <Stack space="space.200">
        <Inline spread="space-between" alignBlock="center" shouldWrap>
          <Stack space="space.050">
            <Heading size="small">{`Release Readiness — ${data.projectKey}`}</Heading>
            <Text>{`Standard: ${activeFramework?.standardCode || data.frameworkId}`}</Text>
          </Stack>
          <Button appearance="subtle" isDisabled={loading} onClick={loadData}>
            Refresh
          </Button>
        </Inline>

        {error && (
          <SectionMessage appearance="error" title="Refresh Failed">
            <Text>{error}</Text>
          </SectionMessage>
        )}

        <Inline space="space.200" shouldWrap>
          <Stack space="space.050">
            <Text>Avg Score</Text>
            <Badge
              max={100}
              appearance={
                data.stats.averageScore >= (data.policy?.minPassingScore || 85)
                  ? 'added'
                  : 'important'
              }
            >
              {data.stats.averageScore}
            </Badge>
          </Stack>
          <Stack space="space.050">
            <Text>Ready</Text>
            <Badge max={100} appearance="success">
              {data.stats.readyCount}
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

        {nonZeroVerdicts.length > 0 && (
          <DonutChart
            title="Verdict Distribution"
            data={nonZeroVerdicts}
            valueAccessor="count"
            labelAccessor="verdict"
            colorAccessor="key"
            showMarkLabels={true}
            height={220}
            colorPalette={verdictColors}
          />
        )}

        <DynamicTable
          head={tableHead}
          rows={tableRows}
          emptyView={<Text>No blocked or drifted issues detected.</Text>}
        />
      </Stack>
    </Box>
  );
}

function DashboardGadgetApp() {
  const context = useProductContext();

  if (!context) {
    return (
      <Box padding="space.200">
        <Inline space="space.100" alignBlock="center">
          <Spinner size="medium" />
          <Text>Initializing ComplyGate gadget...</Text>
        </Inline>
      </Box>
    );
  }

  const entryPoint = context?.extension?.entryPoint;
  const configuredProjectKey = context?.extension?.gadgetConfiguration?.projectKey || '';

  if (entryPoint === 'edit') {
    return <GadgetEditView initialProjectKey={configuredProjectKey} />;
  }

  return <GadgetDashboardView projectKey={configuredProjectKey} />;
}

ForgeReconciler.render(
  <React.StrictMode>
    <DashboardGadgetApp />
  </React.StrictMode>
);
