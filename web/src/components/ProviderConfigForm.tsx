import { useContext } from 'react';
import { Link } from 'react-router-dom';
import { useTranslation } from 'react-i18next';
import { Check, ExternalLink } from 'lucide-react';
import { cn } from '../lib/cn';
import { parseZoneNames, raisedFastTTL, type ConfigValues, type ProviderConfigField, type ProviderType } from '../lib/provider-form';
import { Field, Input, PasswordInput, Textarea } from './Field';
import { FieldError } from './SettingsSection';
import Callout from './Callout';
import { HelpContext } from './help-context';

// Texts come from the provider description in English; a translation under
// <textPrefix>.<id> replaces them where one exists. DNS providers use
// providerForm.types; tunnel accesses have their own namespace, because a
// tunnel type may share its id with a DNS provider ("cloudflare").
const DEFAULT_TEXT_PREFIX = 'providerForm.types';

function useProviderText(prefix = DEFAULT_TEXT_PREFIX) {
  const { t } = useTranslation();
  return {
    t,
    name: (p: ProviderType) => t(`${prefix}.${p.id}.name`, { defaultValue: p.name }),
    label: (p: ProviderType, f: ProviderConfigField) => t(`${prefix}.${p.id}.fields.${f.key}.label`, { defaultValue: f.label }),
    help: (p: ProviderType, f: ProviderConfigField) => (f.help ? t(`${prefix}.${p.id}.fields.${f.key}.help`, { defaultValue: f.help }) : undefined),
    permission: (p: ProviderType, i: number) => t(`${prefix}.${p.id}.permissions.${i}`, { defaultValue: p.permissions[i] }),
  };
}

/** The provider types as selectable chips; a single type is shown as plain text. */
export function ProviderTypePicker({ types, value, onChange, textPrefix }: { types: ProviderType[]; value: string; onChange: (id: string) => void; textPrefix?: string }) {
  const { t, name } = useProviderText(textPrefix);
  if (types.length <= 1) {
    return (
      <p className="text-sm">
        <span className="text-fg-muted">{t('providerForm.type')}: </span>
        <span className="font-medium text-fg">{types[0] ? name(types[0]) : '—'}</span>
      </p>
    );
  }
  return (
    <div role="radiogroup" aria-label={t('providerForm.type')}>
      <span className="mb-1.5 block text-sm font-medium text-fg">{t('providerForm.type')}</span>
      <div className="flex flex-wrap gap-2">
        {types.map((p) => {
          const on = p.id === value;
          return (
            <button
              key={p.id}
              type="button"
              role="radio"
              aria-checked={on}
              onClick={() => onChange(p.id)}
              className={cn(
                'inline-flex items-center gap-2 rounded-lg border px-3 py-1.5 text-sm font-medium',
                on ? 'border-accent bg-accent-soft text-fg' : 'border-border text-fg-muted hover:border-border-strong hover:text-fg',
              )}
            >
              {on && <Check className="h-4 w-4 text-accent" aria-hidden="true" />}
              {name(p)}
            </button>
          );
        })}
      </div>
    </div>
  );
}

interface FormProps {
  type: ProviderType;
  values: ConfigValues;
  onChange: (values: ConfigValues) => void;
  /** Editing a stored provider: secret fields may stay empty to keep their value. */
  editing?: boolean;
  /** An error that belongs to one field, by config key. */
  fieldError?: { key: string; message: string } | null;
  onSubmit?: () => void;
  idPrefix: string;
  /** Translation namespace of the type's texts (default providerForm.types). */
  textPrefix?: string;
}

/** The config fields of one provider type, built from its description. */
export function ProviderConfigFields({ type, values, onChange, editing, fieldError, onSubmit, idPrefix, textPrefix }: FormProps) {
  const { t, label, help } = useProviderText(textPrefix);
  return (
    <div className="space-y-4">
      {type.config_fields.map((f) => {
        const id = `${idPrefix}-${f.key}`;
        const err = fieldError?.key === f.key ? fieldError.message : '';
        const hint = editing && f.secret ? t('providerForm.secretKeep') : help(type, f);
        const props = {
          id,
          value: values[f.key] ?? '',
          onChange: (e: { target: { value: string } }) => onChange({ ...values, [f.key]: e.target.value }),
          onKeyDown: (e: { key: string }) => { if (e.key === 'Enter') onSubmit?.(); },
          placeholder: editing && f.secret ? t('providerForm.secretUnchanged') : f.placeholder,
          autoComplete: 'off',
          'aria-invalid': err ? true : undefined,
          'aria-required': f.required && !(editing && f.secret) ? true : undefined,
        };
        return (
          <Field key={f.key} label={f.required ? label(type, f) : t('providerForm.optional', { label: label(type, f) })} htmlFor={id} hint={err ? undefined : hint}>
            {f.secret
              ? <PasswordInput {...props} className="font-mono placeholder:font-sans" />
              : <Input {...props} />}
            <FieldError>{err}</FieldError>
          </Field>
        );
      })}
    </div>
  );
}

/** What the credentials must be allowed to do, with where to create them. */
export function ProviderPermissions({ type, textPrefix }: { type: ProviderType; textPrefix?: string }) {
  const { t, permission } = useProviderText(textPrefix);
  const help = useContext(HelpContext);
  if (type.permissions.length === 0 && !type.setup_url && !type.help_page) return null;
  const linkClass = 'inline-flex items-center gap-1 font-medium';
  return (
    <Callout tone="neutral" title={<span className="font-semibold text-fg">{t('providerForm.permissionsTitle')}</span>}>
      {type.permissions.length > 0 && (
        <ul className="mt-1 list-disc space-y-0.5 pl-5">
          {type.permissions.map((_, i) => <li key={i}>{permission(type, i)}</li>)}
        </ul>
      )}
      {!type.lists_zones && <p className="mt-2">{t('providerForm.manualZonesNote')}</p>}
      {!type.apex_cname && <p className="mt-2">{t('providerForm.noApexNote')}</p>}
      {raisedFastTTL(type) !== null && <p className="mt-2">{t('providerForm.minTTLNote', { ttl: raisedFastTTL(type) })}</p>}
      {(type.setup_url || type.help_page) && (
        <p className="mt-2 flex flex-wrap gap-x-4 gap-y-1">
          {type.setup_url && (
            <a href={type.setup_url} target="_blank" rel="noreferrer" className={linkClass}>
              {t('providerForm.createCredentials')}<ExternalLink className="h-3.5 w-3.5" aria-hidden="true" />
            </a>
          )}
          {type.help_page && (help
            ? <button type="button" onClick={() => help.openHelp(type.help_page)} className={cn(linkClass, 'underline underline-offset-2')}>{t('providerForm.guide')}</button>
            : <Link to={`/help/${type.help_page}`} className={linkClass}>{t('providerForm.guide')}</Link>)}
        </p>
      )}
    </Callout>
  );
}

/**
 * Zone names typed by hand, for providers that cannot list their zones. The
 * parsed result goes to onChange on every keystroke.
 */
export function ManualZonesInput({ id, value, onChange, already = [] }: { id: string; value: string; onChange: (text: string) => void; already?: string[] }) {
  const { t } = useTranslation();
  const { zones, invalid } = parseZoneNames(value);
  const known = zones.filter((z) => already.includes(z));
  return (
    <Field label={t('providerForm.manualZones')} htmlFor={id} hint={invalid.length ? undefined : t('providerForm.manualZonesHint')}>
      <Textarea id={id} rows={3} value={value} onChange={(e) => onChange(e.target.value)} placeholder="example.com" className="font-mono" aria-invalid={invalid.length ? true : undefined} />
      <FieldError>{invalid.length ? t('providerForm.invalidZones', { zones: invalid.join(', ') }) : ''}</FieldError>
      {known.length > 0 && <p className="mt-1.5 text-xs text-fg-muted">{t('providerForm.zonesKnown', { zones: known.join(', ') })}</p>}
    </Field>
  );
}
