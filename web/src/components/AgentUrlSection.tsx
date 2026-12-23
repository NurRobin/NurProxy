import { useEffect, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { Link } from 'react-router-dom';
import { api, ApiError } from '../lib/api';
import { AGENT_URL_SETTING, agentUrlInvalid } from '../lib/install';
import { serverErrorText } from '../lib/server-errors';
import { Field, Input } from './Field';
import SettingsSection, { FieldError, SaveFooter } from './SettingsSection';
import { useToast } from './toast-context';

interface AgentUrlSectionProps {
  id: string;
  /** GET /settings as key → value. */
  stored: Record<string, string>;
  /** Called after a save with the keys that changed. */
  onSaved: (changed: Record<string, string>) => void;
  onDirtyChange: (dirty: boolean) => void;
}

/**
 * "Address for agents": the orchestrator URL that install and helper bootstrap
 * commands are prefilled with. Empty means the dashboard's own address.
 */
export default function AgentUrlSection({ id, stored, onSaved, onDirtyChange }: AgentUrlSectionProps) {
  const { t } = useTranslation();
  const toast = useToast();
  const saved = stored[AGENT_URL_SETTING] ?? '';
  const [value, setValue] = useState(saved);
  const [error, setError] = useState('');
  const [saving, setSaving] = useState(false);
  // A stored value that changed elsewhere moves the field, unless it was edited.
  const [seen, setSeen] = useState(saved);
  if (seen !== saved) {
    setSeen(saved);
    if (value === seen) setValue(saved);
  }
  const dirty = value.trim() !== saved;
  useEffect(() => { onDirtyChange(dirty); }, [dirty, onDirtyChange]);
  useEffect(() => () => onDirtyChange(false), [onDirtyChange]);

  const check = (v: string) => (agentUrlInvalid(v) ? t('settings.agentUrl.invalid') : '');

  async function save() {
    const problem = check(value);
    if (problem) { setError(problem); return; }
    setSaving(true); setError('');
    try {
      const res = await api.updateSetting(AGENT_URL_SETTING, value.trim());
      setValue(res.value); setSeen(res.value);
      onSaved({ [AGENT_URL_SETTING]: res.value });
      toast.success(t('settings.agentUrl.saved'));
    } catch (err) {
      if (err instanceof ApiError && err.status === 400) setError(t('settings.agentUrl.invalid'));
      else toast.error(serverErrorText(t, err, t('settings.saveFailedGeneric')));
    } finally {
      setSaving(false);
    }
  }

  return (
    <SettingsSection
      id={id}
      title={t('settings.agentUrl.title')}
      description={t('settings.agentUrl.description')}
      footer={<SaveFooter dirty={dirty} saving={saving} onSave={save} />}
    >
      <Field label={t('settings.agentUrl.label')} htmlFor="agent-url" hint={error ? undefined : t('settings.agentUrl.hint', { origin: window.location.origin })} className="max-w-md">
        <Input
          id="agent-url"
          type="url"
          inputMode="url"
          value={value}
          onChange={(e) => { setValue(e.target.value); setError(''); }}
          onBlur={() => setError(check(value))}
          className="font-mono placeholder:font-sans"
          placeholder={window.location.origin}
          spellCheck={false}
          autoComplete="off"
          aria-invalid={!!error}
          aria-describedby={error ? 'agent-url-error' : undefined}
        />
        <FieldError id="agent-url-error">{error}</FieldError>
      </Field>
      <p className="text-xs text-fg-muted">
        <Link to="/help/agents#orchestrator-behind-a-reverse-proxy-or-vpn" className="font-medium underline">{t('settings.agentUrl.learnMore')}</Link>
      </p>
    </SettingsSection>
  );
}
