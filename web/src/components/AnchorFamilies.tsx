import { useTranslation } from 'react-i18next';
import Callout from './Callout';
import { Field } from './Field';
import { cn } from '../lib/cn';
import { anchorFamilies, type AnchorFamilies } from '../lib/anchorFamilies';
import type { Agent } from '../lib/types';

const OPTIONS: AnchorFamilies[] = ['both', 'v4', 'v6'];

/**
 * AnchorFamiliesField picks which address records the agent's anchor gets.
 * Choosing IPv6 only shows the warning right away, so nobody saves it without
 * reading what it means.
 */
export function AnchorFamiliesField({ name, value, onChange, agent }: {
  name: string;
  value: AnchorFamilies;
  onChange: (v: AnchorFamilies) => void;
  /** The agent being edited, for the hint that fits its reported addresses. */
  agent?: Pick<Agent, 'public_ip' | 'public_ip6'>;
}) {
  const { t } = useTranslation();
  const hintId = `${name}-hint`;
  return (
    <div>
      <Field label={t('anchorFamilies.label')} help="anchor-families">
        <div role="radiogroup" aria-label={t('anchorFamilies.label')} aria-describedby={hintId} className="inline-flex flex-wrap rounded-lg border border-border-input bg-bg p-0.5">
          {OPTIONS.map((v) => (
            <label
              key={v}
              className={cn(
                'flex h-8 cursor-pointer items-center justify-center rounded-md px-3 text-sm font-medium transition-colors',
                'has-[:focus-visible]:ring-2 has-[:focus-visible]:ring-accent/40',
                value === v ? 'bg-accent text-accent-fg' : 'text-fg-muted hover:text-fg',
              )}
            >
              <input type="radio" name={name} value={v} checked={value === v} onChange={() => onChange(v)} className="sr-only" />
              {t(`anchorFamilies.option.${v}`)}
            </label>
          ))}
        </div>
      </Field>
      <p id={hintId} className="mt-1.5 text-xs text-fg-muted">
        {value === 'both' && agent?.public_ip6 && !agent.public_ip ? t('anchorFamilies.hintOnlyV6Reported') : t(`anchorFamilies.hint.${value}`)}
      </p>
      {value === 'v6' && <div className="mt-3"><IPv6OnlyWarning /></div>}
    </div>
  );
}

/** IPv6OnlyWarning says who cannot reach the domains and what helps. */
export function IPv6OnlyWarning({ domainCount }: { domainCount?: number }) {
  const { t } = useTranslation();
  return (
    <Callout tone="warning" title={t('anchorFamilies.warnTitle')}>
      <p>{domainCount !== undefined ? t('anchorFamilies.warnBodyCount', { count: domainCount }) : t('anchorFamilies.warnBody')}</p>
      <p className="mt-1 text-xs opacity-90">{t('anchorFamilies.warnTunnel')}</p>
    </Callout>
  );
}

/** AnchorFamiliesValue is the read-only line on the agent detail. */
export function AnchorFamiliesValue({ agent }: { agent: Pick<Agent, 'anchor_families'> }) {
  const { t } = useTranslation();
  return <>{t(`anchorFamilies.option.${anchorFamilies(agent)}`)}</>;
}
