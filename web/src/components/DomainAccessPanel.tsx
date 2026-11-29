import { useId, useState, type ReactNode } from 'react';
import { useTranslation } from 'react-i18next';
import { HelpCircle, Plus, X } from 'lucide-react';
import Button from './Button';
import { Checkbox, Input, PasswordInput, Textarea } from './Field';
import { invalidIpEntries, type AccessDraft } from '../lib/access';
import type { ProxyCapabilities } from '../lib/types';

interface Props {
  value: AccessDraft;
  onChange: (next: AccessDraft) => void;
  /** From accessErrors (i18n keys) or accessErrorFromApi (API text). */
  errors: Record<string, string>;
  disabled?: boolean;
  /** The serving agent's capabilities; an option it reports false is greyed out unless a value is set. */
  caps?: ProxyCapabilities;
}

/** "?" next to a label: the text shows on hover, focus or tap. */
function Tip({ label, text }: { label: string; text: string }) {
  const { t } = useTranslation();
  const [open, setOpen] = useState(false);
  const id = useId();
  return (
    <span className="relative inline-flex" onMouseEnter={() => setOpen(true)} onMouseLeave={() => setOpen(false)}>
      <button type="button" aria-label={t('help.whatIs', { term: label })} aria-describedby={open ? id : undefined} aria-expanded={open}
        onClick={() => setOpen((v) => !v)} onFocus={() => setOpen(true)} onBlur={() => setOpen(false)}
        onKeyDown={(e) => { if (e.key === 'Escape') setOpen(false); }}
        className="flex h-5 w-5 items-center justify-center rounded-full text-fg-faint transition-colors hover:text-fg focus-visible:text-fg">
        <HelpCircle className="h-3.5 w-3.5" aria-hidden="true" />
      </button>
      {open && (
        <span id={id} role="tooltip"
          className="absolute left-1/2 top-full z-30 mt-1.5 w-64 -translate-x-1/2 rounded-lg border border-border bg-surface px-3 py-2 text-xs font-normal leading-5 text-fg shadow-card">
          {text}
        </span>
      )}
    </span>
  );
}

function Label({ htmlFor, children, tip }: { htmlFor?: string; children: ReactNode; tip?: { label: string; text: string } }) {
  return (
    <div className="mb-1.5 flex items-center gap-1.5">
      <label htmlFor={htmlFor} className="text-sm font-medium text-fg">{children}</label>
      {tip && <Tip {...tip} />}
    </div>
  );
}

function Section({ title, tip, note, children }: { title: string; tip?: string; note?: string; children: ReactNode }) {
  return (
    <section className="space-y-3 border-t border-border pt-4 first:border-t-0 first:pt-0">
      <div className="flex items-center gap-1.5">
        <h3 className="text-sm font-semibold text-fg">{title}</h3>
        {tip && <Tip label={title} text={tip} />}
        {note && <span className="text-xs text-fg-faint">· {note}</span>}
      </div>
      {children}
    </section>
  );
}

/**
 * The Access tab of the domain dialog: basic auth, IP allow/block lists,
 * response headers with HSTS, rate limit and timeouts. Controlled: the dialog
 * keeps the draft, counts it as unsaved and saves it with its one Save button.
 */
export default function DomainAccessPanel({ value, onChange, errors, disabled = false, caps }: Props) {
  const { t } = useTranslation();
  const uid = useId();
  // The password field opens on "change", or right away when none is stored.
  const [changingPassword, setChangingPassword] = useState(false);
  const set = (patch: Partial<AccessDraft>) => onChange({ ...value, ...patch });

  const msg = (key: string, entries?: string) => {
    const e = errors[key];
    if (!e) return undefined;
    return e.startsWith('access.') ? t(e, { entries }) : e;
  };
  const err = (key: string, text?: string) =>
    text ? <p id={`${uid}-${key}-err`} className="mt-1.5 text-xs text-danger-fg">{text}</p> : null;
  const describe = (key: string, text?: string) => (text ? { 'aria-invalid': true as const, 'aria-describedby': `${uid}-${key}-err` } : {});

  // An option the backend cannot render stays editable while it holds a value,
  // so it can still be removed.
  const supported = (cap: keyof ProxyCapabilities, hasValue: boolean) => !caps || caps[cap] !== false || hasValue;
  const unsupported = t('access.unsupported');

  const authOk = supported('basic_auth', value.authEnabled);
  const ipOk = supported('ip_filter', value.allowlist.trim() !== '' || value.blocklist.trim() !== '');
  const headersOk = supported('custom_headers', value.hsts || value.headers.length > 0);
  const rateOk = supported('rate_limit', value.rateLimit.trim() !== '');

  const showPasswordInput = !value.passwordSet || changingPassword;
  const userErr = msg('authUser');
  const pwErr = msg('authPassword');
  const allowErr = msg('allowlist', invalidIpEntries(value.allowlist).join(', '));
  const blockErr = msg('blocklist', invalidIpEntries(value.blocklist).join(', '));
  const headersErr = msg('headers');

  const updateHeader = (i: number, patch: Partial<AccessDraft['headers'][number]>) =>
    set({ headers: value.headers.map((h, j) => (j === i ? { ...h, ...patch } : h)) });

  const numberField = (key: 'rateLimit' | 'timeoutRead' | 'timeoutWrite' | 'timeoutIdle', label: string, unit: string, placeholder: string, ok = true) => {
    const id = `${uid}-${key}`;
    const e = msg(key);
    return (
      <div>
        <Label htmlFor={id}>{label}</Label>
        <div className="relative">
          <Input id={id} inputMode="numeric" value={value[key]} placeholder={placeholder} disabled={disabled || !ok}
            title={ok ? undefined : unsupported} className="pr-12" {...describe(key, e)}
            onChange={(ev) => set({ [key]: ev.target.value } as Partial<AccessDraft>)} />
          <span className="pointer-events-none absolute inset-y-0 right-3 flex items-center text-xs text-fg-faint">{unit}</span>
        </div>
        {err(key, e)}
      </div>
    );
  };

  return (
    <div className="space-y-5">
      <Section title={t('access.authTitle')} tip={t('access.authTip')} note={authOk ? undefined : unsupported}>
        <Checkbox label={t('access.authEnable')} checked={value.authEnabled} disabled={disabled || !authOk}
          onChange={(e) => set({ authEnabled: e.target.checked })} />
        {value.authEnabled && (
          <div className="grid gap-3 sm:grid-cols-2">
            <div>
              <Label htmlFor={`${uid}-user`}>{t('access.username')}</Label>
              <Input id={`${uid}-user`} autoComplete="off" value={value.authUser} disabled={disabled} {...describe('authUser', userErr)}
                onChange={(e) => set({ authUser: e.target.value })} />
              {err('authUser', userErr)}
            </div>
            <div>
              <Label htmlFor={`${uid}-pw`}>{t('access.password')}</Label>
              {showPasswordInput ? (
                <>
                  <PasswordInput id={`${uid}-pw`} autoComplete="new-password" value={value.authPassword} disabled={disabled}
                    placeholder={value.passwordSet ? t('access.passwordNew') : undefined} {...describe('authPassword', pwErr)}
                    onChange={(e) => set({ authPassword: e.target.value })} />
                  {value.passwordSet && (
                    <button type="button" disabled={disabled}
                      onClick={() => { setChangingPassword(false); set({ authPassword: '' }); }}
                      className="mt-1.5 text-xs font-medium text-accent hover:underline">
                      {t('access.passwordKeep')}
                    </button>
                  )}
                </>
              ) : (
                <div className="flex h-[38px] items-center gap-1.5 text-sm text-fg-muted">
                  <span>{t('access.passwordSet')}</span>
                  <span aria-hidden="true">·</span>
                  <button type="button" disabled={disabled} onClick={() => setChangingPassword(true)}
                    className="font-medium text-accent hover:underline">
                    {t('access.passwordChange')}
                  </button>
                </div>
              )}
              {err('authPassword', pwErr)}
            </div>
          </div>
        )}
      </Section>

      <Section title={t('access.ipTitle')} note={ipOk ? undefined : unsupported}>
        <div className="grid gap-3 sm:grid-cols-2">
          <div>
            <Label htmlFor={`${uid}-allow`} tip={{ label: t('access.allowlist'), text: t('access.allowlistTip') }}>{t('access.allowlist')}</Label>
            <Textarea id={`${uid}-allow`} rows={4} spellCheck={false} className="font-mono" value={value.allowlist}
              placeholder={'192.168.1.0/24\n10.0.0.5'} disabled={disabled || !ipOk} {...describe('allowlist', allowErr)}
              onChange={(e) => set({ allowlist: e.target.value })} />
            {err('allowlist', allowErr)}
          </div>
          <div>
            <Label htmlFor={`${uid}-block`} tip={{ label: t('access.blocklist'), text: t('access.blocklistTip') }}>{t('access.blocklist')}</Label>
            <Textarea id={`${uid}-block`} rows={4} spellCheck={false} className="font-mono" value={value.blocklist}
              placeholder="203.0.113.7" disabled={disabled || !ipOk} {...describe('blocklist', blockErr)}
              onChange={(e) => set({ blocklist: e.target.value })} />
            {err('blocklist', blockErr)}
          </div>
        </div>
      </Section>

      <Section title={t('access.headersTitle')} tip={t('access.headersTip')} note={headersOk ? undefined : unsupported}>
        <Checkbox checked={value.hsts} disabled={disabled || !headersOk} onChange={(e) => set({ hsts: e.target.checked })}
          label={<span className="inline-flex items-center gap-1.5">{t('access.hsts')}<Tip label={t('access.hsts')} text={t('access.hstsTip')} /></span>} />
        {value.headers.map((h, i) => {
          const e = msg(`header.${i}`);
          return (
            <div key={i}>
              <div className="flex items-center gap-2">
                <Input aria-label={t('access.headerName')} placeholder={t('access.headerName')} className="min-w-0 flex-1" value={h.key}
                  disabled={disabled || !headersOk} {...describe(`header.${i}`, e)} onChange={(ev) => updateHeader(i, { key: ev.target.value })} />
                <Input aria-label={t('access.headerValue')} placeholder={t('access.headerValue')} className="min-w-0 flex-1" value={h.value}
                  disabled={disabled || !headersOk} onChange={(ev) => updateHeader(i, { value: ev.target.value })} />
                <button type="button" disabled={disabled} aria-label={t('access.headerRemove')} title={t('access.headerRemove')}
                  onClick={() => set({ headers: value.headers.filter((_, j) => j !== i) })}
                  className="flex h-[38px] w-9 flex-shrink-0 items-center justify-center rounded-lg text-fg-muted transition-colors hover:bg-danger-soft hover:text-danger-fg">
                  <X className="h-4 w-4" />
                </button>
              </div>
              {err(`header.${i}`, e)}
            </div>
          );
        })}
        {err('headers', headersErr)}
        <Button variant="secondary" size="sm" disabled={disabled || !headersOk || value.headers.length >= 32}
          onClick={() => set({ headers: [...value.headers, { key: '', value: '' }] })}>
          <Plus className="h-3.5 w-3.5" aria-hidden="true" />
          {t('access.headerAdd')}
        </Button>
      </Section>

      <Section title={t('access.limitsTitle')} tip={t('access.limitsTip')}>
        <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
          {numberField('rateLimit', t('access.rateLimit'), t('access.unitRate'), t('access.off'), rateOk)}
          {numberField('timeoutRead', t('access.timeoutRead'), t('access.unitSeconds'), t('access.default'))}
          {numberField('timeoutWrite', t('access.timeoutWrite'), t('access.unitSeconds'), t('access.default'))}
          {numberField('timeoutIdle', t('access.timeoutIdle'), t('access.unitSeconds'), t('access.default'))}
        </div>
        {!rateOk && <p className="text-xs text-fg-faint">{t('access.rateUnsupported')}</p>}
      </Section>
    </div>
  );
}
