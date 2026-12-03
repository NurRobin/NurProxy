import { useCallback, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { Link } from 'react-router-dom';
import { Globe, RotateCw } from 'lucide-react';
import { api, ApiError } from '../lib/api';
import { anchorFamilies } from '../lib/anchorFamilies';
import { cn } from '../lib/cn';
import {
  familyPublished, isExternalVantage, lastReachCheck, REACH_PORTS, reachByVantage, reachFindings, reachPollMs, reachVantage,
  reachVerdict, unreachableFamilies, type ReachFamily, type ReachFinding, type ReachVerdict,
} from '../lib/reachability';
import type { Agent, AgentReachability, AgentReachabilityReport, ReachState } from '../lib/types';
import { usePolling } from '../lib/usePolling';
import { formatDateTime, formatRelativeTime } from '../lib/utils';
import { isTunnelEdge } from '../lib/tunnel';
import { TunnelHelpLink } from './AgentTunnel';
import Button from './Button';
import Callout from './Callout';
import ConfirmDialog from './ConfirmDialog';
import { errMessage, useToast } from './toast-context';

const STATE_DOT: Record<ReachState, string> = {
  reachable: 'bg-success',
  unreachable: 'bg-warning',
  unknown: 'bg-fg-faint',
};

const VERDICT_TEXT: Record<ReachVerdict, string> = {
  none: 'text-fg-muted',
  reachable: 'text-fg',
  partial: 'text-warning-fg',
  unreachable: 'text-warning-fg',
  unknown: 'text-fg-muted',
};

/** "aus Sicht des Orchestrators" / "aus Sicht von Agent edge2" / "aus Sicht von check-host.net". */
function useVantageLabel(agents: Pick<Agent, 'id' | 'name' | 'fqdn'>[], rows: AgentReachability[]) {
  const { t } = useTranslation();
  return (vantage: string) => {
    const v = reachVantage(vantage, agents, rows.find((r) => r.vantage === vantage)?.vantage_name);
    if (v.kind === 'orchestrator') return t('reach.vantage.orchestrator');
    return v.kind === 'external' ? t('reach.vantage.external', { name: v.name }) : t('reach.vantage.agent', { name: v.name });
  };
}

function familyList(families: ReachFamily[]): string {
  return families.map((f) => (f === 'v4' ? 'IPv4' : 'IPv6')).join(', ');
}

function CellState({ row }: { row?: AgentReachability }) {
  const { t } = useTranslation();
  if (!row) return <span className="text-fg-faint">—</span>;
  return (
    <span className="inline-flex items-center gap-1.5" title={row.detail || undefined}>
      <span className={cn('h-1.5 w-1.5 flex-shrink-0 rounded-full', STATE_DOT[row.state])} aria-hidden="true" />
      <span className={row.state === 'unreachable' ? 'text-warning-fg' : row.state === 'unknown' ? 'text-fg-muted' : 'text-fg'}>
        {t(`reach.state.${row.state}`)}
      </span>
    </span>
  );
}

function FindingCallout({ finding, vantageLabel, onEditFamilies, onUseTunnel }: {
  finding: ReachFinding;
  vantageLabel: (v: string) => string;
  onEditFamilies?: () => void;
  onUseTunnel?: () => void;
}) {
  const { t } = useTranslation();
  const where = t('reach.where', { families: familyList(finding.families), ports: finding.ports.join(', '), count: finding.ports.length });
  return (
    <Callout tone={finding.tone} title={`${t(`reach.state.${finding.state}`)} · ${where}`}>
      <p>{t(`reach.cause.${finding.key}`)}</p>
      <p className="mt-1"><span className="font-semibold">{t('reach.nextStep')}</span> {t(`reach.step.${finding.key}`)}</p>
      {finding.editFamilies && onEditFamilies && (
        <p className="mt-1.5">
          <button type="button" onClick={onEditFamilies} className="font-semibold underline decoration-current/60 underline-offset-2 hover:decoration-2">
            {t('reach.editFamilies')}
          </button>
        </p>
      )}
      {finding.tunnel && (
        <p className="mt-1.5">
          {t('reach.tunnelHint')}{' '}
          {onUseTunnel
            ? <button type="button" onClick={onUseTunnel} className="font-semibold underline decoration-current/60 underline-offset-2 hover:decoration-2">{t('reach.useTunnel')}</button>
            : <TunnelHelpLink>{t('reach.tunnelGuide')}</TunnelHelpLink>}
        </p>
      )}
      <p className="mt-1.5 text-xs opacity-90">
        {vantageLabel(finding.vantage)}
        {finding.detail && <> · <span className="break-words font-mono">{finding.detail}</span></>}
      </p>
    </Callout>
  );
}

/**
 * ReachabilityPanel shows whether visitors reach the agent from outside on 80
 * and 443, per address family, with the likely cause and the next step, and
 * starts a new check. It is a hint: the agent's domains keep their status.
 */
export function ReachabilityPanel({ agent, agents, onEditFamilies, onUseTunnel }: {
  agent: Agent;
  /** All agents, to name another agent that probed this one. */
  agents: Pick<Agent, 'id' | 'name' | 'fqdn'>[];
  /** Opens the agent's settings, where the address families are. */
  onEditFamilies?: () => void;
  /** Opens the agent's settings, where it can become a tunnel edge. */
  onUseTunnel?: () => void;
}) {
  // A tunnel edge has no open ports by design, so there is nothing to check.
  if (isTunnelEdge(agent)) return <TunnelEdgeReachNote />;
  return <ReachabilityChecks agent={agent} agents={agents} onEditFamilies={onEditFamilies} onUseTunnel={onUseTunnel} />;
}

/** In place of the checks on a tunnel edge. */
function TunnelEdgeReachNote() {
  const { t } = useTranslation();
  return (
    <section id="agent-reachability" className="mt-6 border-t border-border pt-6">
      <h3 className="text-base font-semibold text-fg">{t('reach.title')}</h3>
      <p className="mt-0.5 text-sm text-fg-muted">{t('reach.tunnelEdge')}</p>
    </section>
  );
}

function ReachabilityChecks({ agent, agents, onEditFamilies, onUseTunnel }: {
  agent: Agent;
  agents: Pick<Agent, 'id' | 'name' | 'fqdn'>[];
  onEditFamilies?: () => void;
  onUseTunnel?: () => void;
}) {
  const { t } = useTranslation();
  const toast = useToast();
  const [report, setReport] = useState<AgentReachabilityReport | null>(null);
  const vantageLabel = useVantageLabel(agents, report?.results ?? []);
  // An orchestrator without the endpoint: the panel stays away.
  const [unsupported, setUnsupported] = useState(false);
  const [loadFailed, setLoadFailed] = useState(false);
  const [starting, setStarting] = useState(false);
  const checking = starting || !!report?.checking;
  // The external check runs only when the operator confirms it.
  const [confirmExternal, setConfirmExternal] = useState(false);
  const [startingExternal, setStartingExternal] = useState(false);
  const external = report?.external ?? null;
  const checkingExternal = startingExternal || !!report?.external_checking;

  const load = useCallback(async () => {
    if (unsupported) return;
    try {
      const r = await api.getAgentReachability(agent.id);
      setReport(r);
      setLoadFailed(false);
    } catch (err) {
      if (err instanceof ApiError && err.status === 404) setUnsupported(true);
      else setLoadFailed(true);
    }
  }, [agent.id, unsupported]);
  usePolling(load, reachPollMs(checking || checkingExternal));

  async function checkNow() {
    setStarting(true);
    try {
      await api.checkAgentReachability(agent.id);
      await load();
    } catch (err) {
      toast.error(errMessage(err, t('reach.checkFailed')));
    } finally {
      setStarting(false);
    }
  }

  async function checkExternal() {
    if (!external) return;
    setStartingExternal(true);
    try {
      await api.checkAgentReachabilityExternal(agent.id);
      setConfirmExternal(false);
      await load();
    } catch (err) {
      setConfirmExternal(false);
      if (err instanceof ApiError && err.status === 429) toast.error(t('reach.external.rateLimited'));
      else if (err instanceof ApiError && err.status === 409 && report?.external_checking) toast.error(t('reach.external.running', { name: external.name }));
      else toast.error(errMessage(err, t('reach.external.failed', { name: external.name })));
    } finally {
      setStartingExternal(false);
    }
  }

  if (unsupported) return null;

  const rows = report?.results ?? [];
  const families = anchorFamilies(agent);
  const verdict = reachVerdict(rows, families);
  const last = lastReachCheck(rows);
  const views = reachByVantage(rows);
  const findings = reachFindings(rows, families);
  const noAddress = !agent.public_ip && !agent.public_ip6;
  const vantageLabelName = (vantage: string) => {
    const v = reachVantage(vantage, agents, rows.find((r) => r.vantage === vantage)?.vantage_name);
    return v.kind === 'orchestrator' ? '' : v.name;
  };

  return (
    <section id="agent-reachability" className="mt-6 border-t border-border pt-6" aria-live={checking ? 'polite' : undefined}>
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="min-w-0">
          <h3 className="text-base font-semibold text-fg">{t('reach.title')}</h3>
          <p className={cn('mt-0.5 text-sm', VERDICT_TEXT[verdict])}>
            {checking
              ? t('reach.checking')
              : verdict === 'none' && noAddress
                ? t('reach.noAddress')
                : t(`reach.verdict.${verdict}`)}
            {!checking && last && <span className="text-fg-muted" title={formatDateTime(last)}> · {t('reach.checkedAt', { time: formatRelativeTime(last) })}</span>}
          </p>
        </div>
        <Button variant="secondary" size="sm" loading={checking} disabled={noAddress || agent.status !== 'adopted'} onClick={checkNow}
          title={agent.status !== 'adopted' ? t('reach.needsOnline') : undefined}>
          {!checking && <RotateCw className="h-4 w-4" aria-hidden="true" />}
          {checking ? t('reach.checkingShort') : t('reach.checkNow')}
        </Button>
      </div>

      {external && (
        <div className="mt-3 flex flex-wrap items-center gap-x-3 gap-y-1">
          <Button variant="ghost" size="sm" loading={checkingExternal}
            disabled={noAddress || agent.status !== 'adopted' || checkingExternal}
            title={agent.status !== 'adopted' ? t('reach.needsOnline') : undefined}
            onClick={() => setConfirmExternal(true)}>
            {!checkingExternal && <Globe className="h-4 w-4" aria-hidden="true" />}
            {checkingExternal ? t('reach.external.checking', { name: external.name }) : t('reach.external.button', { name: external.name })}
          </Button>
        </div>
      )}

      {loadFailed && !report && <p className="mt-3 text-sm text-fg-muted">{t('reach.loadFailed')}</p>}

      {views.length > 0 && (
        <div className="mt-4 space-y-4">
          {views.map((v) => (
            <div key={v.vantage}>
              <p className="text-xs text-fg-muted">
                {vantageLabel(v.vantage)} · <span title={formatDateTime(v.checkedAt)}>{formatRelativeTime(v.checkedAt)}</span>
              </p>
              <div className="mt-1.5 overflow-x-auto rounded-lg border border-border">
                <table className="w-full text-sm">
                  <caption className="sr-only">{t('reach.tableCaption', { vantage: vantageLabel(v.vantage) })}</caption>
                  <thead>
                    <tr className="text-left text-xs text-fg-muted">
                      <th scope="col" className="px-3 py-1.5 font-medium">{t('reach.family')}</th>
                      {REACH_PORTS.map((p) => <th key={p} scope="col" className="px-3 py-1.5 font-medium">{t('reach.port', { port: p })}</th>)}
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-border border-t border-border">
                    {v.families.map((f) => (
                      <tr key={f}>
                        <th scope="row" className="whitespace-nowrap px-3 py-2 text-left font-medium text-fg">
                          {f === 'v4' ? 'IPv4' : 'IPv6'}
                          {!familyPublished(f, families) && <span className="ml-1.5 text-xs font-normal text-fg-muted">({t('reach.notPublished')})</span>}
                        </th>
                        {REACH_PORTS.map((p) => <td key={p} className="px-3 py-2"><CellState row={v.cells[`${f}:${p}`]} /></td>)}
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
              {isExternalVantage(v.vantage) && (
                <p className="mt-1.5 text-xs text-fg-muted">
                  {t('reach.external.tcpOnly', { name: vantageLabelName(v.vantage) })}
                </p>
              )}
            </div>
          ))}
        </div>
      )}

      {report?.hairpin && (
        <div className="mt-4"><Callout tone="neutral" title={t('reach.hairpinTitle')}>{t('reach.hairpinNote')}</Callout></div>
      )}

      {findings.length > 0 && (
        <div className="mt-4 space-y-3">
          {findings.map((f) => (
            <FindingCallout key={`${f.vantage}-${f.key}-${f.state}`} finding={f} vantageLabel={vantageLabel} onEditFamilies={onEditFamilies} onUseTunnel={onUseTunnel} />
          ))}
        </div>
      )}

      {verdict !== 'none' && <p className="mt-3 text-xs text-fg-muted">{t('reach.hintOnly')}</p>}

      {external && (
        <ConfirmDialog
          open={confirmExternal}
          onClose={() => setConfirmExternal(false)}
          onConfirm={checkExternal}
          loading={startingExternal}
          title={t('reach.external.confirmTitle', { name: external.name })}
          message={[
            t('reach.external.confirmMessage', { name: external.name }),
            agent.public_ip6 && !external.families.includes('v6') ? t('reach.external.v4Only', { name: external.name }) : '',
          ].filter(Boolean).join('\n\n')}
          confirmLabel={t('reach.external.confirm')}
        />
      )}
    </section>
  );
}

/**
 * ReachabilityChip is the quiet hint at a domain whose agent the last check
 * did not reach from outside. Nothing shows while the agent is reachable or
 * the result is only unknown; the domain's own status is left as it is.
 */
export function ReachabilityChip({ agent, rows, className }: {
  agent: Pick<Agent, 'name' | 'anchor_families'> & { dns_mode?: string };
  rows: AgentReachability[] | null | undefined;
  className?: string;
}) {
  const { t } = useTranslation();
  if (isTunnelEdge(agent)) return null;
  const failed = unreachableFamilies(rows, anchorFamilies(agent));
  if (failed.length === 0) return null;
  const label = failed.length === 1 ? t('reach.chipFamily', { family: familyList(failed) }) : t('reach.chip');
  return (
    <Link
      to={`/agents?agent=${encodeURIComponent(agent.name)}`}
      title={t('reach.chipTitle', { agent: agent.name, families: familyList(failed) })}
      className={cn(className, 'bg-warning-soft text-warning-fg hover:underline')}
    >
      {label}
    </Link>
  );
}
