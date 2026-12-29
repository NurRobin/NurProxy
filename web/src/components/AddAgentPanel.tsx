import { useEffect, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { api } from '../lib/api';
import { refreshAttention } from '../lib/attention';
import type { Agent, Zone } from '../lib/types';
import {
  adoptZonePreselection, agentAddresses, agentInstallCommand, agentOrchestratorUrl, agentInstallInvalid, agentInstallPlaceholders, firstLabel, fqdnInZone, fqdnTaken,
  latestAgent, localHostname, normalizeFqdn, ORCHESTRATOR_URL_PLACEHOLDER,
} from '../lib/install';
import { usePolling } from '../lib/usePolling';
import { useAgentUrl } from '../lib/useAgentUrl';
import { cn } from '../lib/cn';
import { formatRelativeTime } from '../lib/utils';
import Modal from './Modal';
import Button, { Spinner } from './Button';
import Callout from './Callout';
import { CommandBlock } from './CommandBlock';
import { AnchorFamiliesField } from './AnchorFamilies';
import type { AnchorFamilies } from '../lib/anchorFamilies';
import MultiSelect from './MultiSelect';
import { Checkbox, Field, Input } from './Field';
import { useHelp } from './help-context';
import { useToast, errMessage } from './toast-context';

// After this long without a pending agent the panel lists what usually goes wrong.
const TROUBLE_AFTER_MS = 30_000;

interface AddAgentBodyProps {
  /** All agents, kept fresh by onRefresh; pending ones are offered for approval. */
  agents: Agent[];
  zones: Zone[];
  /** Re-reads the agent list. Called every few seconds while the body is shown. */
  onRefresh: () => void;
  /** Opens the approve dialog for a pending agent. */
  onApprove: (agent: Agent) => void;
}

/**
 * AddAgentBody is the "install an agent" flow shared by the Agents page and the
 * setup wizard: where the agent reaches the orchestrator, the edge host's FQDN,
 * the install command, then a live wait until the new agent registers and can
 * be approved.
 */
export function AddAgentBody({ agents, zones, onRefresh, onApprove }: AddAgentBodyProps) {
  const { t } = useTranslation();
  const { openHelp } = useHelp();
  // Prefilled with Settings → Address for agents once it has loaded, unless
  // the field was edited meanwhile; without one, the dashboard's own address.
  const storedAgentUrl = useAgentUrl();
  const [orchestratorUrl, setOrchestratorUrl] = useState(window.location.origin);
  const [urlEdited, setUrlEdited] = useState(false);
  const [seenAgentUrl, setSeenAgentUrl] = useState(storedAgentUrl);
  if (seenAgentUrl !== storedAgentUrl) {
    setSeenAgentUrl(storedAgentUrl);
    if (!urlEdited) setOrchestratorUrl(agentOrchestratorUrl(storedAgentUrl, window.location.origin));
  }
  const [fqdn, setFqdn] = useState('');
  // The wait starts when the command was copied: before that there is nothing
  // the agent could have done.
  const [copied, setCopied] = useState(false);
  const [waitedLong, setWaitedLong] = useState(false);

  usePolling(onRefresh, 3000, { topics: ['agent'] });

  useEffect(() => {
    if (!copied) return;
    setWaitedLong(false);
    const timer = setTimeout(() => setWaitedLong(true), TROUBLE_AFTER_MS);
    return () => clearTimeout(timer);
  }, [copied]);

  const host = normalizeFqdn(fqdn);
  const taken = fqdnTaken(host, agents);
  const outsideZones = host !== '' && zones.length > 0 && !zones.some((z) => fqdnInZone(host, z.name));
  const command = agentInstallCommand(orchestratorUrl, fqdn);
  const missing = agentInstallPlaceholders(orchestratorUrl, fqdn);
  // A typo in either field would end up in a command that runs as root.
  const invalid = agentInstallInvalid(orchestratorUrl, fqdn);
  const copyBlockedReason = taken
    ? t('agents.add.copyTaken')
    : invalid ? t(invalid === 'url' ? 'setup.copyBadUrl' : 'setup.copyBadFqdn')
    : missing.length === 2 ? t('setup.copyNeedsBoth')
      : missing.length === 1
        ? missing[0] === ORCHESTRATOR_URL_PLACEHOLDER ? t('setup.copyNeedsUrl') : t('setup.copyNeedsFqdn')
        : undefined;
  const localHost = localHostname(orchestratorUrl);

  // The agent for the FQDN just typed goes first; others waiting are still shown.
  const pending = agents
    .filter((a) => a.status === 'pending')
    .sort((a, b) => Number(normalizeFqdn(b.fqdn) === host) - Number(normalizeFqdn(a.fqdn) === host));

  const markCopied = () => { if (!copyBlockedReason) setCopied(true); };

  return (
    <div className="space-y-5">
      <div>
        <Field label={t('setup.orchestratorUrl')} htmlFor="add-agent-orch" help="orchestrator-url">
          <Input
            id="add-agent-orch"
            value={orchestratorUrl}
            onChange={(e) => { setOrchestratorUrl(e.target.value); setUrlEdited(true); }}
            className="font-mono placeholder:font-sans"
            placeholder="https://nurproxy.example.com"
            aria-invalid={invalid === 'url' || undefined}
          />
        </Field>
        {localHost && (
          <div className="mt-2"><Callout tone="warning">{t('setup.orchestratorLocal', { host: localHost })}</Callout></div>
        )}
      </div>

      <div>
        <Field label={t('setup.fqdnLabel')} htmlFor="add-agent-fqdn" help="fqdn">
          <Input
            id="add-agent-fqdn"
            value={fqdn}
            onChange={(e) => setFqdn(e.target.value)}
            className="font-mono placeholder:font-sans"
            placeholder={t('setup.fqdnPlaceholder')}
            autoComplete="off"
            aria-invalid={taken || invalid === 'fqdn' || undefined}
            aria-describedby={taken || outsideZones ? 'add-agent-fqdn-note' : undefined}
          />
        </Field>
        {/* A malformed value is explained once, at the command it blocks. */}
        {(taken || outsideZones) && invalid !== 'fqdn' && (
          <p id="add-agent-fqdn-note" className={cn('mt-1.5 text-xs', taken ? 'text-danger-fg' : 'text-warning-fg')}>
            {taken ? t('agents.add.fqdnTaken') : t('agents.add.fqdnOutsideZones')}
          </p>
        )}
      </div>

      {/* The copy button lives in CommandBlock; a click on it (or a manual copy
          of the selected text) starts the wait below. */}
      <div onClickCapture={(e) => { if ((e.target as HTMLElement).closest('button')) markCopied(); }} onCopy={markCopied}>
        <CommandBlock
          text={command}
          label={t('setup.runThis')}
          explanation={t('setup.installExplain')}
          placeholders={missing}
          copyBlockedReason={copyBlockedReason}
        />
      </div>

      {/* A host that already runs nginx or Apache on :80/:443 needs no extra flag:
          the agent detects it and offers existing mode once it is approved. */}
      <p className="-mt-2 text-xs text-fg-muted">
        {t('agents.add.existingHint')}{' '}
        <button type="button" onClick={() => openHelp('existing-proxies')} className="font-medium text-accent hover:underline">
          {t('agents.add.existingHintLink')}
        </button>
      </p>

      <div aria-live="polite">
        {pending.length > 0 ? (
          <ul className="space-y-2">
            {pending.map((agent) => (
              <li key={agent.id} className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-warning-border bg-warning-soft/40 px-4 py-3">
                <div className="min-w-0 flex-1">
                  {/* The hostname identifies the host: it wraps instead of being cut off. */}
                  <p className="break-all font-medium text-fg">{agent.fqdn}</p>
                  <p className="text-xs text-fg-muted">
                    {[agent.public_ip, agent.version, t('agents.registeredAgo', { when: formatRelativeTime(agent.created_at) })].filter(Boolean).join(' · ')}
                  </p>
                </div>
                <Button size="sm" onClick={() => onApprove(agent)}>{t('setup.approve')}</Button>
              </li>
            ))}
          </ul>
        ) : copied && (
          <div role="status" className="rounded-lg border border-dashed border-border-strong px-4 py-3">
            <p className="flex items-center gap-3 text-sm text-fg">
              <Spinner className="h-4 w-4 shrink-0 text-accent" />
              {t('setup.waiting')}
            </p>
            {waitedLong && (
              <div className="mt-3">
                <Callout tone="warning" title={t('setup.notShowing')}>
                  <ul className="mt-1 list-disc space-y-1 pl-4 text-xs">
                    <li>{t('setup.troubleReach', { url: orchestratorUrl.trim() || t('setup.orchestratorFallback') })}</li>
                    <li>{t('setup.troubleFirewall')}</li>
                    <li>{t('agents.add.troubleJournal')} <code className="font-mono">sudo journalctl -u nurproxy-agent -n 50</code></li>
                  </ul>
                  <button
                    type="button"
                    onClick={() => openHelp('agent-reachability')}
                    className="mt-1.5 font-medium underline underline-offset-2"
                  >
                    {t('setup.troubleGuide')}
                  </button>
                </Callout>
              </div>
            )}
          </div>
        )}
      </div>
    </div>
  );
}

interface AddAgentPanelProps extends AddAgentBodyProps {
  open: boolean;
  onClose: () => void;
}

/** AddAgentPanel shows AddAgentBody in a dialog on the Agents page. */
export default function AddAgentPanel({ open, onClose, ...body }: AddAgentPanelProps) {
  const { t } = useTranslation();
  return (
    <Modal
      open={open}
      onClose={onClose}
      title={t('agents.add.title')}
      wide
      footer={<Button variant="secondary" onClick={onClose}>{t('common.close')}</Button>}
    >
      {open && <AddAgentBody {...body} />}
    </Modal>
  );
}

interface ApproveAgentDialogProps {
  /** The pending agent to approve; null keeps the dialog closed. */
  agent: Agent | null;
  /** The polled agent list; the dialog shows the agent's latest report from it. */
  agents?: Agent[];
  zones: Zone[];
  onClose: () => void;
  /** Called after the agent was adopted, with the display name it got. */
  onApproved: (agent: Agent, name: string) => void;
}

/**
 * ApproveAgentDialog adopts a pending agent: display name (first label of the
 * hostname), the zones it may manage (preselected from the hostname), the
 * anchor hostname its domains point at, and the DNS mode. The Agents page and
 * the setup wizard use this same dialog.
 */
export function ApproveAgentDialog({ agent: opened, agents, zones, onClose, onApproved }: ApproveAgentDialogProps) {
  const { t } = useTranslation();
  const agent = latestAgent(opened, agents);
  const toast = useToast();
  const [name, setName] = useState('');
  const [fqdn, setFqdn] = useState('');
  const [zoneIds, setZoneIds] = useState<Set<string>>(new Set());
  const [dnsMode, setDnsMode] = useState<'static' | 'ddns'>('static');
  const [ddnsInterval, setDdnsInterval] = useState(60);
  const [families, setFamilies] = useState<AnchorFamilies>('both');
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState('');

  // Reset the form for each agent; zones may arrive after the dialog opened.
  const agentId = agent?.id;
  useEffect(() => {
    if (!agent) return;
    setName(firstLabel(agent.fqdn));
    setFqdn(agent.fqdn);
    setDnsMode('static');
    setDdnsInterval(60);
    setFamilies('both');
    setError('');
    // eslint-disable-next-line react-hooks/exhaustive-deps -- only when another agent is opened
  }, [agentId]);
  const zoneKey = zones.map((z) => z.id).join(',');
  useEffect(() => {
    if (agent) setZoneIds(adoptZonePreselection(agent.fqdn, zones));
    // eslint-disable-next-line react-hooks/exhaustive-deps -- only when another agent is opened or the zones load
  }, [agentId, zoneKey]);

  async function approve() {
    if (!agent) return;
    setSaving(true);
    setError('');
    try {
      await api.adoptAgent(agent.id, {
        name: name.trim() || undefined,
        fqdn: fqdn.trim() || undefined,
        zone_ids: zoneIds.size > 0 ? [...zoneIds] : undefined,
        dns_mode: dnsMode,
        ddns_interval: dnsMode === 'ddns' ? ddnsInterval : undefined,
        anchor_families: families !== 'both' ? families : undefined,
      });
      const shown = name.trim() || agent.fqdn;
      toast.success(t('agents.adopted', { name: shown }));
      void refreshAttention();
      onApproved(agent, shown);
    } catch (err) {
      setError(errMessage(err, t('setup.adoptFailed')));
    } finally {
      setSaving(false);
    }
  }

  const addresses = agent ? agentAddresses(agent) : [];
  const selectedNames = zones.filter((z) => zoneIds.has(z.id)).map((z) => z.name);
  const fqdnOutside = fqdn.trim() !== '' && zoneIds.size > 0 && !selectedNames.some((n) => fqdnInZone(fqdn, n));

  return (
    <Modal
      open={agent !== null}
      onClose={onClose}
      title={t('setup.approveAgent')}
      description={agent?.fqdn}
      footer={agent && (
        <>
          <Button variant="secondary" onClick={onClose}>{t('common.cancel')}</Button>
          <Button onClick={approve} loading={saving}>{t('setup.approveAgent')}</Button>
        </>
      )}
    >
      {agent && (
        <div className="space-y-4">
          {error && <div role="alert"><Callout tone="danger">{error}</Callout></div>}
          {/* The agent registers before its address lookup is done and reports
              the address a moment later. */}
          <p className="flex items-center gap-2 text-sm text-fg-muted" aria-live="polite">
            <span>{t('agentOnboarding.publicIp')}:</span>
            {addresses.length > 0 ? (
              <span className="break-all font-mono text-fg">{addresses.join(' · ')}</span>
            ) : (
              <span className="flex items-center gap-1.5"><Spinner className="h-3.5 w-3.5 shrink-0 text-accent" />{t('agentOnboarding.ipPending')}</span>
            )}
          </p>
          <Field label={t('setup.displayName')} htmlFor="adopt-name">
            <Input id="adopt-name" value={name} onChange={(e) => setName(e.target.value)} placeholder={t('setup.displayNamePh')} />
          </Field>
          <Field label={t('setup.dnsZones')} help="zone">
            <ZonePicker zones={zones} selected={zoneIds} onChange={setZoneIds} />
          </Field>
          <Field label={t('agents.anchorFqdn')} htmlFor="adopt-fqdn" help="fqdn">
            <Input id="adopt-fqdn" value={fqdn} onChange={(e) => setFqdn(e.target.value)} className="font-mono" placeholder="edge1.example.com" />
          </Field>
          {zones.length > 0 && zoneIds.size === 0 ? (
            <Callout tone="warning">{t('agents.noZoneWarn')}</Callout>
          ) : fqdnOutside && (
            <Callout tone="warning">{t('agents.anchorFqdnWarn')}</Callout>
          )}
          <Field label={t('setup.dnsMode')} help="dns-mode">
            <DnsModeToggle name="adopt-dns-mode" value={dnsMode} onChange={setDnsMode} />
          </Field>
          {dnsMode === 'ddns' && <DdnsIntervalField value={ddnsInterval} onChange={setDdnsInterval} />}
          <AnchorFamiliesField name="adopt-anchor-families" value={families} onChange={setFamilies} agent={agent} />
        </div>
      )}
    </Modal>
  );
}

// ZonePicker lists the zones an agent may manage. A handful of zones is a plain
// checkbox list; only a long list gets the boxed, scrolling multi-select.
export function ZonePicker({ zones, selected, onChange }: { zones: Zone[]; selected: Set<string>; onChange: (ids: Set<string>) => void }) {
  const { t } = useTranslation();
  if (zones.length > 4) {
    return (
      <MultiSelect
        items={zones.map((z) => ({ id: z.id, label: z.name }))}
        selected={selected}
        onChange={onChange}
        maxHeightClass="max-h-40"
        emptyHint={t('setup.noZonesYet')}
      />
    );
  }
  if (zones.length === 0) return <p className="text-sm text-fg-muted">{t('setup.noZonesYet')}</p>;
  return (
    <div>
      {zones.map((z) => (
        <Checkbox
          key={z.id}
          label={z.name}
          checked={selected.has(z.id)}
          onChange={(e) => {
            const next = new Set(selected);
            if (e.target.checked) next.add(z.id); else next.delete(z.id);
            onChange(next);
          }}
        />
      ))}
    </div>
  );
}

// DnsModeToggle is a two-way segmented control built on native radios, so the
// arrow keys and screen readers treat it as one radio group.
export function DnsModeToggle<M extends 'static' | 'ddns' | 'tunnel' = 'static' | 'ddns'>({ name, value, onChange, withTunnel }: {
  name: string;
  value: M;
  onChange: (v: M) => void;
  /** Offer "Tunnel" as a third anchor mode (edit dialog of an adopted agent). */
  withTunnel?: boolean;
}) {
  const { t } = useTranslation();
  const options = [['static', t('setup.static')], ['ddns', t('setup.ddns')]] as [M, string][];
  if (withTunnel) options.push(['tunnel' as M, t('tunnel.mode')]);
  return (
    <div className="inline-flex flex-wrap rounded-lg border border-border-input bg-bg p-0.5">
      {options.map(([v, label]) => (
        <label
          key={v}
          className={cn(
            'flex h-8 min-w-24 cursor-pointer items-center justify-center rounded-md px-4 text-sm font-medium transition-colors',
            'has-[:focus-visible]:ring-2 has-[:focus-visible]:ring-accent/40',
            value === v ? 'bg-accent text-accent-fg' : 'text-fg-muted hover:text-fg',
          )}
        >
          <input type="radio" name={name} value={v} checked={value === v} onChange={() => onChange(v)} className="sr-only" />
          {label}
        </label>
      ))}
    </div>
  );
}

export function DdnsIntervalField({ value, onChange }: { value: number; onChange: (v: number) => void }) {
  const { t } = useTranslation();
  return (
    <Field label={t('agents.ddnsIntervalLabel', { seconds: value })} htmlFor="ddns-interval">
      <input id="ddns-interval" type="range" min={30} max={600} step={10} value={value} onChange={(e) => onChange(Number(e.target.value))} className="w-full" />
      <div className="flex justify-between text-xs text-fg-muted"><span>30s</span><span>600s</span></div>
    </Field>
  );
}
