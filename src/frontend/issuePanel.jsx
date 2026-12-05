import React, { useCallback, useEffect, useState } from 'react';
import ForgeReconciler, {
  Badge,
  Box,
  Button,
  ButtonGroup,
  CodeBlock,
  DynamicTable,
  Heading,
  Inline,
  Label,
  LinkButton,
  Lozenge,
  ProgressBar,
  SectionMessage,
  Select,
  Spinner,
  Stack,
  Tab,
  TabList,
  TabPanel,
  Tabs,
  Text,
  TextArea,
  Textfield,
} from '@forge/react';
import { invoke } from '@forge/bridge';

const VERDICT_APPEARANCE = {
  READY_TO_SHIP: 'success',
  WAIVED: 'inprogress',
  CONDITIONAL_REVIEW: 'moved',
  BLOCKED: 'removed',
};

const SHORT_FRAMEWORK_LABEL = {
  SOC2_CC8_1: 'SOC 2',
  HIPAA_CHANGE: 'HIPAA',
  ISO27001_A832: 'ISO 27001',
};

const SHORT_VERDICT_LABEL = {
  READY_TO_SHIP: 'READY',
  WAIVED: 'WAIVED',
  CONDITIONAL_REVIEW: 'REVIEW',
  BLOCKED: 'BLOCKED',
};

const WAIVER_TTL_OPTIONS = [
  { label: '24 Hours (P0 Hotfix)', value: 24 },
  { label: '48 Hours (Weekend Window)', value: 48 },
  { label: '72 Hours (Audit Grace)', value: 72 },
  { label: '7 Days (168h Extended)', value: 168 },
];

const RISK_APPEARANCE = {
  LOW: 'success',
  MEDIUM: 'inprogress',
  HIGH: 'moved',
  CRITICAL: 'removed',
};

const EVIDENCE_OPTIONS = [
  { label: 'CI Test Run', value: 'CI_TEST' },
  { label: 'Security Scan (SAST/DAST)', value: 'SECURITY_SCAN' },
  { label: 'QA Verification', value: 'QA_VERIFICATION' },
  { label: 'Rollback / Runbook Plan', value: 'ROLLBACK_PLAN' },
  { label: 'Peer Review Note', value: 'PEER_REVIEW' },
  { label: 'Other Evidence', value: 'OTHER' },
];

const RISK_OPTIONS = [
  { label: 'Auto-Classify (Recommended)', value: 'AUTO' },
  { label: 'LOW', value: 'LOW' },
  { label: 'MEDIUM', value: 'MEDIUM' },
  { label: 'HIGH', value: 'HIGH' },
  { label: 'CRITICAL', value: 'CRITICAL' },
];

function isSafeHttpUrl(url) {
  return /^https?:\/\//i.test(String(url || '').trim());
}

function IssuePanelApp() {
  const [data, setData] = useState(null);
  const [loading, setLoading] = useState(true);
  const [busyAction, setBusyAction] = useState('');
  const [error, setError] = useState('');
  const [statusBanner, setStatusBanner] = useState('');

  const [evidenceType, setEvidenceType] = useState(EVIDENCE_OPTIONS[0]);
  const [evidenceSummary, setEvidenceSummary] = useState('');
  const [evidenceUrl, setEvidenceUrl] = useState('');
  const [showWaiverForm, setShowWaiverForm] = useState(false);
  const [waiverTtl, setWaiverTtl] = useState(WAIVER_TTL_OPTIONS[0]);
  const [waiverIncidentRef, setWaiverIncidentRef] = useState('');
  const [waiverReason, setWaiverReason] = useState('');

  const loadCompliance = useCallback(async () => {
    setLoading(true);
    setError('');
    try {
      const res = await invoke('getIssueCompliance');
      setData(res);
    } catch (err) {
      setError(err?.message || 'Failed to load compliance evaluation.');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadCompliance();
  }, [loadCompliance]);

  const runMutation = async (resolverName, payload, successMsg) => {
    setBusyAction(resolverName);
    setError('');
    setStatusBanner('');
    try {
      const updated = await invoke(resolverName, payload);
      setData(updated);
      if (successMsg) setStatusBanner(successMsg);
      return true;
    } catch (err) {
      setError(err?.message || `Action ${resolverName} failed.`);
      return false;
    } finally {
      setBusyAction('');
    }
  };

  if (loading && !data) {
    return (
      <Box padding="space.200">
        <Inline space="space.100" alignBlock="center">
          <Spinner size="medium" />
          <Text>Evaluating compliance controls...</Text>
        </Inline>
      </Box>
    );
  }

  if (!data) {
    return (
      <SectionMessage appearance="error" title="ComplyGate Error">
        <Text>{error || 'Unable to load issue compliance context.'}</Text>
      </SectionMessage>
    );
  }

  const {
    evaluation,
    storedRecord,
    sealVerification,
    frameworks,
    frameworkId,
    auditPackMarkdown,
  } = data;
  const sandboxEnabled = data.policy?.sandboxModeEnabled !== false;
  const isAdmin = data.isProjectAdmin !== false;
  const sodAttempts = storedRecord.sodAttempts || [];
  const alreadySealedCurrent = Boolean(
    evaluation.latestSeal &&
      !evaluation.driftDetected &&
      evaluation.latestSeal.frameworkId === frameworkId
  );

  const frameworkOptions = frameworks.map((fw) => ({
    label: `${fw.standardCode} — ${fw.name}`,
    value: fw.id,
  }));
  const currentFrameworkOption =
    frameworkOptions.find((o) => o.value === frameworkId) || frameworkOptions[0];

  const currentRiskOption =
    RISK_OPTIONS.find((o) => o.value === (storedRecord.riskOverride || 'AUTO')) ||
    RISK_OPTIONS[0];

  const controlHead = {
    cells: [
      { key: 'control', content: 'Control Gate' },
      { key: 'status', content: 'Status' },
      { key: 'weight', content: 'Weight' },
      { key: 'detail', content: 'Finding & Context' },
    ],
  };

  const controlRows = evaluation.controls.map((ctrl) => ({
    key: ctrl.id,
    cells: [
      { key: `${ctrl.id}-name`, content: <Text weight="semibold">{ctrl.name}</Text> },
      {
        key: `${ctrl.id}-status`,
        content: (
          <Lozenge appearance={ctrl.passed ? 'success' : 'removed'} isBold>
            {ctrl.passed ? 'PASS' : 'FAIL'}
          </Lozenge>
        ),
      },
      { key: `${ctrl.id}-weight`, content: `${ctrl.weight} pts` },
      { key: `${ctrl.id}-detail`, content: ctrl.detail },
    ],
  }));

  const evidenceHead = {
    cells: [
      { key: 'type', content: 'Type' },
      { key: 'source', content: 'Source' },
      { key: 'summary', content: 'Summary & Link' },
      { key: 'loggedAt', content: 'Logged' },
      { key: 'action', content: 'Action' },
    ],
  };

  const evidenceRows = (storedRecord.evidence || []).map((ev, idx) => ({
    key: ev.id || `ev-${idx}`,
    cells: [
      {
        key: `type-${idx}`,
        content: <Lozenge appearance="inprogress">{ev.type}</Lozenge>,
      },
      { key: `src-${idx}`, content: ev.source || 'UI' },
      {
        key: `sum-${idx}`,
        content: isSafeHttpUrl(ev.referenceUrl) ? (
          <Inline space="space.100" alignBlock="center" shouldWrap>
            <Text>{ev.summary}</Text>
            <LinkButton
              appearance="link"
              spacing="none"
              href={ev.referenceUrl}
              target="_blank"
            >
              Open link
            </LinkButton>
          </Inline>
        ) : (
          ev.summary
        ),
      },
      {
        key: `at-${idx}`,
        content: ev.loggedAt ? ev.loggedAt.slice(0, 19).replace('T', ' ') : '-',
      },
      {
        key: `act-${idx}`,
        content: ev.id ? (
          <Button
            appearance="subtle"
            spacing="compact"
            isDisabled={Boolean(busyAction)}
            onClick={() =>
              runMutation(
                'deleteEvidence',
                { evidenceId: ev.id },
                'Evidence removed and compliance score recomputed.'
              )
            }
          >
            Remove
          </Button>
        ) : (
          '-'
        ),
      },
    ],
  }));

  const seals = storedRecord.seals || [];
  const driftEvents = storedRecord.driftEvents || [];
  const hasDriftAlert = Boolean(evaluation.driftDetected || driftEvents.length > 0);

  const driftHead = {
    cells: [
      { key: 'detectedAt', content: 'Detected At' },
      { key: 'actor', content: 'Actor' },
      { key: 'scoreImpact', content: 'Score Impact' },
      { key: 'verdict', content: 'Verdict After Edit' },
    ],
  };

  const driftRows = driftEvents
    .slice()
    .reverse()
    .map((d, idx) => ({
      key: `drift-${idx}-${d.detectedAt || idx}`,
      cells: [
        {
          key: `dt-${idx}`,
          content: d.detectedAt ? d.detectedAt.slice(0, 19).replace('T', ' ') : '-',
        },
        { key: `ac-${idx}`, content: d.actor || 'Jira User' },
        { key: `sc-${idx}`, content: `${d.previousScore} -> ${d.currentScore}` },
        {
          key: `vd-${idx}`,
          content: (
            <Lozenge appearance={VERDICT_APPEARANCE[d.currentVerdict] || 'default'} isBold>
              {d.currentVerdict}
            </Lozenge>
          ),
        },
      ],
    }));

  return (
    <Stack space="space.200">
      {error && (
        <SectionMessage appearance="error" title="Action Error">
          <Text>{error}</Text>
        </SectionMessage>
      )}

      {statusBanner && (
        <SectionMessage appearance="success" title="Updated">
          <Text>{statusBanner}</Text>
        </SectionMessage>
      )}

      {evaluation.sodViolation && (
        <SectionMessage
          appearance="error"
          title="Separation of Duties (SoD) Violation Detected"
        >
          <Text>
            The assigned change author attempted to self-approve this ticket. Regulated frameworks
            require an independent teammate to record peer sign-off.
          </Text>
        </SectionMessage>
      )}

      {hasDriftAlert && (
        <SectionMessage
          appearance="warning"
          title={`Post-Seal Compliance Drift Detected (${driftEvents.length} event(s))`}
        >
          <Text>
            This issue context or evidence changed after its last SHA-256 seal. Review the updated
            controls and click "Seal & Post Audit Pack" to re-anchor the audit trail.
          </Text>
        </SectionMessage>
      )}

      {evaluation.waiverActive && evaluation.waiver && (
        <SectionMessage
          appearance="warning"
          title={`Active Emergency Break-Glass Waiver (Expires ${evaluation.waiver.expiresAt.slice(0, 19).replace('T', ' ')} UTC)`}
        >
          <Stack space="space.075">
            <Text>
              {`Granted by ${evaluation.waiver.grantedByName}${
                evaluation.waiver.incidentRef ? ` | Incident: ${evaluation.waiver.incidentRef}` : ''
              }: ${evaluation.waiver.reason}`}
            </Text>
            {isAdmin && (
              <Box>
                <Button
                  appearance="subtle"
                  spacing="compact"
                  isDisabled={Boolean(busyAction)}
                  onClick={() =>
                    runMutation(
                      'revokeEmergencyWaiver',
                      {},
                      'Emergency compliance waiver revoked.'
                    )
                  }
                >
                  {busyAction === 'revokeEmergencyWaiver' ? 'Revoking...' : 'Revoke Waiver'}
                </Button>
              </Box>
            )}
          </Stack>
        </SectionMessage>
      )}

      {evaluation.waiverExpired && evaluation.waiver && (
        <SectionMessage
          appearance="error"
          title={`Emergency Waiver Expired (${evaluation.waiver.expiresAt.slice(0, 19).replace('T', ' ')} UTC)`}
        >
          <Text>
            {`The ${evaluation.waiver.ttlHours}h break-glass waiver granted by ${evaluation.waiver.grantedByName} has expired. Resolve all missing controls or renew post-hoc review.`}
          </Text>
        </SectionMessage>
      )}

      <Box padding="space.150" backgroundColor="elevation.surface.sunken">
        <Stack space="space.150">
          <Inline spread="space-between" alignBlock="center" shouldWrap>
            <Inline space="space.100" alignBlock="center" shouldWrap>
              <Heading size="small">Release Readiness</Heading>
              <Badge
                max={100}
                appearance={
                  evaluation.score >= (evaluation.policy?.minPassingScore || 85)
                    ? 'added'
                    : 'important'
                }
              >
                {evaluation.score}
              </Badge>
              <Lozenge appearance={VERDICT_APPEARANCE[evaluation.verdict] || 'default'} isBold>
                {evaluation.verdict}
              </Lozenge>
              <Lozenge appearance={RISK_APPEARANCE[evaluation.riskLevel] || 'default'}>
                {`${evaluation.riskLevel} RISK`}
              </Lozenge>
              <Lozenge appearance="inprogress">
                {`Sign-Off ${evaluation.validApproverCount ?? 0}/${evaluation.requiredApprovals ?? 1}`}
              </Lozenge>
              {evaluation.policy?.requireDualSignOffOnCritical &&
                evaluation.riskLevel === 'CRITICAL' && (
                  <Lozenge appearance="moved">4-Eyes Critical</Lozenge>
                )}
              <Lozenge appearance={sandboxEnabled ? 'new' : 'success'}>
                {sandboxEnabled ? 'Sandbox Active' : 'Production Mode'}
              </Lozenge>
            </Inline>
            <Button
              appearance="subtle"
              isDisabled={Boolean(busyAction)}
              onClick={loadCompliance}
            >
              Refresh
            </Button>
          </Inline>

          <ProgressBar
            ariaLabel="Compliance readiness score"
            value={evaluation.score / 100}
            appearance={evaluation.verdict === 'READY_TO_SHIP' ? 'success' : 'default'}
          />

          <Inline space="space.200" shouldWrap>
            <Box>
              <Label labelFor="framework-select">Compliance Framework</Label>
              <Select
                id="framework-select"
                options={frameworkOptions}
                value={currentFrameworkOption}
                isDisabled={Boolean(busyAction) || !isAdmin}
                onChange={(opt) =>
                  runMutation(
                    'updateProjectFramework',
                    { frameworkId: opt.value },
                    `Project framework switched to ${opt.label}.`
                  )
                }
              />
            </Box>
            <Box>
              <Label labelFor="risk-select">Risk Classification</Label>
              <Select
                id="risk-select"
                options={RISK_OPTIONS}
                value={currentRiskOption}
                isDisabled={Boolean(busyAction)}
                onChange={(opt) =>
                  runMutation(
                    'setRiskOverride',
                    { riskOverride: opt.value },
                    `Risk override updated (${opt.label}).`
                  )
                }
              />
            </Box>
          </Inline>

          {Array.isArray(data.frameworkComparison) && data.frameworkComparison.length > 0 && (
            <Inline space="space.100" alignBlock="center" shouldWrap>
              <Text weight="semibold">Cross-Framework:</Text>
              {data.frameworkComparison.map((fw) => (
                <Lozenge
                  key={fw.frameworkId}
                  appearance={VERDICT_APPEARANCE[fw.verdict] || 'default'}
                >
                  {`${SHORT_FRAMEWORK_LABEL[fw.frameworkId] || fw.standardCode}: ${fw.score} (${
                    SHORT_VERDICT_LABEL[fw.verdict] || fw.verdict
                  })`}
                </Lozenge>
              ))}
            </Inline>
          )}
        </Stack>
      </Box>

      <Stack space="space.100">
        <ButtonGroup>
          <Button
            appearance="primary"
            isDisabled={Boolean(busyAction)}
            onClick={() =>
              runMutation(
                'signOffChange',
                {},
                'Peer sign-off recorded and Separation of Duties checked.'
              )
            }
          >
            {busyAction === 'signOffChange' ? 'Signing off...' : 'Record Peer Sign-Off'}
          </Button>
          <Button
            appearance="default"
            isDisabled={
              Boolean(busyAction) ||
              evaluation.verdict === 'BLOCKED' ||
              evaluation.sodViolation ||
              alreadySealedCurrent
            }
            onClick={() =>
              runMutation(
                'sealAndExportAuditPack',
                {},
                'SHA-256 tamper-evident seal created and Audit Pack posted to Jira comments.'
              )
            }
          >
            {busyAction === 'sealAndExportAuditPack'
              ? 'Sealing...'
              : alreadySealedCurrent
                ? 'Sealed (Up to Date)'
                : 'Seal & Post Audit Pack'}
          </Button>
        </ButtonGroup>

        {sandboxEnabled && (
          <Box padding="space.100" backgroundColor="elevation.surface.sunken">
            <Inline space="space.100" alignBlock="center" shouldWrap>
              <Lozenge appearance="new">Judge Sandbox</Lozenge>
              <Button
                appearance="subtle"
                spacing="compact"
                isDisabled={Boolean(busyAction)}
                onClick={() =>
                  runMutation(
                    'seedDemoEvidence',
                    {},
                    'Demo MCP CI/SAST & Rovo rollback evidence seeded.'
                  )
                }
              >
                {busyAction === 'seedDemoEvidence' ? 'Seeding...' : 'Seed Demo Evidence'}
              </Button>
              <Button
                appearance="subtle"
                spacing="compact"
                isDisabled={Boolean(busyAction)}
                onClick={() =>
                  runMutation(
                    'simulateDemoPeerSignOff',
                    {},
                    'Simulated independent peer sign-off recorded (Judge Sandbox).'
                  )
                }
              >
                {busyAction === 'simulateDemoPeerSignOff'
                  ? 'Simulating...'
                  : 'Simulate Peer Sign-Off (Demo)'}
              </Button>
              <Button
                appearance="subtle"
                spacing="compact"
                isDisabled={Boolean(busyAction)}
                onClick={() =>
                  runMutation(
                    'resetDemoState',
                    {},
                    'Issue ComplyGate sandbox state cleared.'
                  )
                }
              >
                {busyAction === 'resetDemoState' ? 'Resetting...' : 'Reset Sandbox'}
              </Button>
            </Inline>
          </Box>
        )}
      </Stack>

      <Tabs id="complygate-issue-tabs">
        <TabList>
          <Tab>Control Gates ({evaluation.controls.filter((c) => c.passed).length}/6)</Tab>
          <Tab>Evidence ({storedRecord.evidence?.length || 0})</Tab>
          <Tab>SHA-256 Seals ({seals.length})</Tab>
        </TabList>

        <TabPanel>
          <Stack space="space.150">
            <DynamicTable head={controlHead} rows={controlRows} />
            {evaluation.approvers?.length > 0 && (
              <Box padding="space.100" backgroundColor="elevation.surface.sunken">
                <Stack space="space.075">
                  <Inline space="space.100" alignBlock="center" shouldWrap>
                    <Text weight="semibold">Recorded Approvals:</Text>
                    {evaluation.approvers.map((a) => (
                      <Inline key={a.accountId} space="space.050" alignBlock="center">
                        <Lozenge appearance={a.isSimulated ? 'new' : 'success'}>
                          {`${a.displayName || a.accountId}${a.isSimulated ? ' [Simulated]' : ''}`}
                        </Lozenge>
                        <Button
                          appearance="subtle"
                          spacing="compact"
                          isDisabled={Boolean(busyAction)}
                          onClick={() =>
                            runMutation(
                              'revokeSignOff',
                              { accountId: a.accountId },
                              `Revoked sign-off for ${a.displayName || a.accountId}.`
                            )
                          }
                        >
                          Revoke
                        </Button>
                      </Inline>
                    ))}
                  </Inline>
                  {sodAttempts.length > 0 && (
                    <Text>{`Audit note: ${sodAttempts.length} prior self-approval attempt(s) logged.`}</Text>
                  )}
                </Stack>
              </Box>
            )}
            {evaluation.remediationSteps.length > 0 && (
              <SectionMessage appearance="information" title="Next Remediation Steps">
                <Stack space="space.050">
                  {evaluation.remediationSteps.map((step, i) => (
                    <Text key={`rem-${i}`}>{`• ${step}`}</Text>
                  ))}
                </Stack>
              </SectionMessage>
            )}

            {isAdmin &&
              !evaluation.waiverActive &&
              !evaluation.sodViolation &&
              (evaluation.verdict === 'BLOCKED' ||
                evaluation.verdict === 'CONDITIONAL_REVIEW') && (
                <Stack space="space.100">
                  <Box>
                    <Button
                      appearance="subtle"
                      spacing="compact"
                      isDisabled={Boolean(busyAction)}
                      onClick={() => setShowWaiverForm((prev) => !prev)}
                    >
                      {showWaiverForm ? 'Hide Waiver Form' : 'Break-Glass Waiver (Admin)'}
                    </Button>
                  </Box>
                  {showWaiverForm && (
                    <Box padding="space.150" backgroundColor="elevation.surface.sunken">
                      <Stack space="space.100">
                        <Heading size="xsmall">Break-Glass Emergency Waiver (Project Admin)</Heading>
                        <Text>
                          Grants time-bound release clearance for P0 production incidents while
                          keeping actual compliance score transparent for post-hoc audit review.
                        </Text>
                        <Inline space="space.150" shouldWrap>
                          <Box>
                            <Label labelFor="waiver-ttl">Duration (TTL)</Label>
                            <Select
                              id="waiver-ttl"
                              options={WAIVER_TTL_OPTIONS}
                              value={waiverTtl}
                              onChange={(opt) => setWaiverTtl(opt)}
                            />
                          </Box>
                          <Box>
                            <Label labelFor="waiver-incident">Incident Reference (Optional)</Label>
                            <Textfield
                              id="waiver-incident"
                              placeholder="e.g. INC-4021 / PagerDuty #982"
                              value={waiverIncidentRef}
                              onChange={(e) => setWaiverIncidentRef(e?.target?.value ?? '')}
                            />
                          </Box>
                        </Inline>
                        <Box>
                          <Label labelFor="waiver-reason">
                            Audit Justification (min 20 characters)
                          </Label>
                          <TextArea
                            id="waiver-reason"
                            minimumRows={2}
                            placeholder="Explain production emergency impact, compensating controls, and post-hoc follow-up plan..."
                            value={waiverReason}
                            onChange={(e) => setWaiverReason(e?.target?.value ?? '')}
                          />
                        </Box>
                        <Box>
                          <Button
                            appearance="warning"
                            isDisabled={Boolean(busyAction) || waiverReason.trim().length < 20}
                            onClick={async () => {
                              const ok = await runMutation(
                                'grantEmergencyWaiver',
                                {
                                  ttlHours: waiverTtl.value,
                                  incidentRef: waiverIncidentRef,
                                  reason: waiverReason,
                                },
                                `Emergency ${waiverTtl.value}h break-glass waiver granted.`
                              );
                              if (ok) {
                                setWaiverIncidentRef('');
                                setWaiverReason('');
                                setShowWaiverForm(false);
                              }
                            }}
                          >
                            {busyAction === 'grantEmergencyWaiver'
                              ? 'Granting Waiver...'
                              : 'Grant Emergency Waiver'}
                          </Button>
                        </Box>
                      </Stack>
                    </Box>
                  )}
                </Stack>
              )}
          </Stack>
        </TabPanel>

        <TabPanel>
          <Stack space="space.150">
            <Box padding="space.150" backgroundColor="elevation.surface.sunken">
              <Stack space="space.100">
                <Heading size="xsmall">Log Verification Evidence</Heading>
                <Label labelFor="ev-type">Evidence Type</Label>
                <Select
                  id="ev-type"
                  options={EVIDENCE_OPTIONS}
                  value={evidenceType}
                  onChange={(opt) => setEvidenceType(opt)}
                />
                <Label labelFor="ev-summary">Verification Summary</Label>
                <Textfield
                  id="ev-summary"
                  placeholder="e.g. Jest + integration suite passed (98% coverage)"
                  value={evidenceSummary}
                  onChange={(e) => setEvidenceSummary(e.target.value)}
                />
                <Label labelFor="ev-url">Reference URL (Optional)</Label>
                <Textfield
                  id="ev-url"
                  placeholder="https://github.com/org/repo/actions/runs/..."
                  value={evidenceUrl}
                  onChange={(e) => setEvidenceUrl(e.target.value)}
                />
                <Button
                  appearance="primary"
                  isDisabled={Boolean(busyAction) || !evidenceSummary.trim()}
                  onClick={async () => {
                    await runMutation(
                      'addEvidence',
                      {
                        type: evidenceType.value,
                        summary: evidenceSummary,
                        referenceUrl: evidenceUrl,
                      },
                      'Evidence logged and score recomputed.'
                    );
                    setEvidenceSummary('');
                    setEvidenceUrl('');
                  }}
                >
                  Add Evidence
                </Button>
              </Stack>
            </Box>

            <DynamicTable
              head={evidenceHead}
              rows={evidenceRows}
              emptyView={<Text>No compliance evidence logged yet.</Text>}
            />
          </Stack>
        </TabPanel>

        <TabPanel>
          <Stack space="space.150">
            <SectionMessage
              appearance={sealVerification.valid ? 'success' : 'error'}
              title={
                sealVerification.valid
                  ? `Seal Chain Integrity Verified (${sealVerification.count} seal(s))`
                  : `Seal Chain Broken at Index ${sealVerification.brokenIndex}`
              }
            >
              <Text>
                Each audit pack is cryptographically chained via SHA-256 (previousHash → hash) in
                Forge KVS to detect post-approval tampering.
              </Text>
            </SectionMessage>

            {driftEvents.length > 0 && (
              <Stack space="space.100">
                <Heading size="xsmall">Post-Seal Drift History</Heading>
                <DynamicTable head={driftHead} rows={driftRows} />
              </Stack>
            )}

            {seals.length > 0 && (
              <Stack space="space.100">
                <Heading size="xsmall">SHA-256 Hash Chain History</Heading>
                <DynamicTable
                  head={{
                    cells: [
                      { key: 'sealedAt', content: 'Sealed At' },
                      { key: 'sealedBy', content: 'Sealed By' },
                      { key: 'verdict', content: 'Score / Verdict' },
                      { key: 'hash', content: 'SHA-256 Chain' },
                    ],
                  }}
                  rows={seals
                    .slice()
                    .reverse()
                    .map((s, idx) => ({
                      key: s.sealId || `seal-${idx}`,
                      cells: [
                        {
                          key: `sa-${idx}`,
                          content: s.sealedAt ? s.sealedAt.slice(0, 19).replace('T', ' ') : '-',
                        },
                        { key: `sb-${idx}`, content: s.sealedBy || 'System' },
                        { key: `sv-${idx}`, content: `${s.score}/100 (${s.verdict})` },
                        {
                          key: `sh-${idx}`,
                          content: `${String(s.hash || '').slice(0, 12)}... <- ${String(
                            s.previousHash || 'GENESIS'
                          ).slice(0, 12)}`,
                        },
                      ],
                    }))}
                />
              </Stack>
            )}

            <Heading size="xsmall">Latest Auditor Evidence Pack (Markdown)</Heading>
            <CodeBlock language="markdown" text={auditPackMarkdown} />
          </Stack>
        </TabPanel>
      </Tabs>
    </Stack>
  );
}

ForgeReconciler.render(
  <React.StrictMode>
    <IssuePanelApp />
  </React.StrictMode>
);
