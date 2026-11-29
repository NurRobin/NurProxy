import { useEffect, useState } from 'react';
import { useTranslation } from 'react-i18next';
import type { Agent, Zone } from '../lib/types';
import { agentInstallCommand, agentInstallPlaceholders, localHostname, ORCHESTRATOR_URL_PLACEHOLDER } from '../lib/install';
import { usePolling } from '../lib/usePolling';
import { formatRelativeTime } from '../lib/utils';
import Modal from './Modal';
import Button, { Spinner } from './Button';
import Callout from './Callout';
import { CommandBlock } from './CommandBlock';
import { Field, Input } from './Field';
import { useHelp } from './help-context';

// After this long without a pending agent the panel lists what usually goes wrong.
const TROUBLE_AFTER_MS = 30_000;

const NOOP = () => {};

interface AddAgentPanelProps {
  open: boolean;
  onClose: () => void;
  /** All agents, kept fresh by the page; pending ones are offered for approval. */
  agents: Agent[];
  zones: Zone[];
  /** Re-reads the agent list. Called every few seconds while the panel is open. */
  onRefresh: () => void;
  /** Opens the approve dialog for a pending agent. */
  onApprove: (agent: Agent) => void;
}

/**
 * AddAgentPanel is the "install another agent" flow outside the setup wizard:
 * where the agent reaches the orchestrator, the edge host's FQDN, the install
 * command, then a live wait until the new agent registers and can be approved.
 */
export default function AddAgentPanel({ open, onClose, agents, zones, onRefresh, onApprove }: AddAgentPanelProps) {
  const { t } = useTranslation();
  const { openHelp } = useHelp();
  const [orchestratorUrl, setOrchestratorUrl] = useState(window.location.origin);
  const [fqdn, setFqdn] = useState('');
  const [waitedLong, setWaitedLong] = useState(false);

  usePolling(open ? onRefresh : NOOP, 3000);

  useEffect(() => {
    if (!open) return;
    setWaitedLong(false);
    const timer = setTimeout(() => setWaitedLong(true), TROUBLE_AFTER_MS);
    return () => clearTimeout(timer);
  }, [open]);

  const command = agentInstallCommand(orchestratorUrl, fqdn);
  const missing = agentInstallPlaceholders(orchestratorUrl, fqdn);
  const copyBlockedReason =
    missing.length === 2 ? t('setup.copyNeedsBoth')
      : missing.length === 1
        ? missing[0] === ORCHESTRATOR_URL_PLACEHOLDER ? t('setup.copyNeedsUrl') : t('setup.copyNeedsFqdn')
        : undefined;
  const localHost = localHostname(orchestratorUrl);
  const host = fqdn.trim().toLowerCase().replace(/\.$/, '');
  const outsideZones = host !== '' && zones.length > 0 && !zones.some((z) => host === z.name || host.endsWith('.' + z.name));
  const taken = host !== '' && agents.some((a) => a.fqdn.toLowerCase() === host && a.status !== 'pending');

  // The agent for the FQDN just typed goes first; others waiting are still shown.
  const pending = agents
    .filter((a) => a.status === 'pending')
    .sort((a, b) => Number(b.fqdn.toLowerCase() === host) - Number(a.fqdn.toLowerCase() === host));

  return (
    <Modal
      open={open}
      onClose={onClose}
      title={t('agents.add.title')}
      wide
      footer={<Button variant="secondary" onClick={onClose}>{t('common.close')}</Button>}
    >
      <div className="space-y-5">
        <div>
          <Field label={t('setup.orchestratorUrl')} htmlFor="add-agent-orch" help="orchestrator-url">
            <Input
              id="add-agent-orch"
              value={orchestratorUrl}
              onChange={(e) => setOrchestratorUrl(e.target.value)}
              className="font-mono placeholder:font-sans"
              placeholder="https://nurproxy.example.com"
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
              aria-invalid={taken || undefined}
            />
          </Field>
          {taken ? (
            <p className="mt-1.5 text-xs text-danger-fg">{t('agents.add.fqdnTaken')}</p>
          ) : outsideZones && (
            <p className="mt-1.5 text-xs text-warning-fg">{t('agents.add.fqdnOutsideZones')}</p>
          )}
        </div>

        <CommandBlock
          text={command}
          label={t('setup.runThis')}
          explanation={t('setup.installExplain')}
          placeholders={missing}
          copyBlockedReason={copyBlockedReason}
        />

        <div aria-live="polite">
          {pending.length === 0 ? (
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
          ) : (
            <ul className="space-y-2">
              {pending.map((agent) => (
                <li key={agent.id} className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-warning-border bg-warning-soft/40 px-4 py-3">
                  <div className="min-w-0">
                    <p className="truncate font-medium text-fg">{agent.fqdn}</p>
                    <p className="text-xs text-fg-muted">
                      {[agent.public_ip, agent.version, t('agents.registeredAgo', { when: formatRelativeTime(agent.created_at) })].filter(Boolean).join(' · ')}
                    </p>
                  </div>
                  <Button size="sm" onClick={() => onApprove(agent)}>{t('setup.approve')}</Button>
                </li>
              ))}
            </ul>
          )}
        </div>
      </div>
    </Modal>
  );
}
