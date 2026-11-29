import { useEffect, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { api } from '../lib/api';
import type { ConfigArtifact } from '../lib/types';
import { changeText, toastOutcome, waitForApply } from '../lib/artifact-apply';
import { describeConfigChange } from '../lib/diff';
import { useToast, errMessage } from './toast-context';
import Modal from './Modal';
import Button, { Spinner } from './Button';
import Callout from './Callout';
import DiffView from './DiffView';

interface Preview {
  artifact: ConfigArtifact;
  agentName: string;
  agentOffline: boolean;
  /** What the reset would put on the host; empty when the agent renders it itself. */
  content: string;
  exact: boolean;
}

/**
 * Confirms "Reset to settings" for a domain's config artifact: it shows what
 * the host runs now next to what the settings render (the server's ?dry=1
 * preview), resets on confirm, waits briefly for the agent's confirmation and
 * reports the outcome in a single toast. Used by the Config page and the
 * domain dialog.
 */
export function ResetToSettingsDialog({ artifactId, open, onClose, onDone }: {
  artifactId: string;
  open: boolean;
  onClose(): void;
  onDone(): void;
}) {
  const { t } = useTranslation();
  const toast = useToast();
  const [preview, setPreview] = useState<Preview | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [runError, setRunError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    if (!open) return;
    let cancelled = false;
    setPreview(null);
    setLoadError(null);
    setRunError(null);
    (async () => {
      try {
        const [artifact, dry, agents] = await Promise.all([
          api.getArtifact(artifactId),
          api.previewResetArtifactToModel(artifactId),
          api.listAgents().catch(() => []),
        ]);
        const agent = agents.find((a) => a.id === artifact.agent_id);
        if (!cancelled) {
          setPreview({
            artifact,
            agentName: agent?.name ?? artifact.agent_id,
            agentOffline: agent?.status === 'offline',
            content: dry.content,
            exact: dry.exact,
          });
        }
      } catch (err) {
        if (!cancelled) setLoadError(errMessage(err, t('config.resetFailed')));
      }
    })();
    return () => { cancelled = true; };
  }, [open, artifactId, t]);

  async function confirm() {
    if (!preview || busy) return;
    setBusy(true);
    setRunError(null);
    try {
      const ver = await api.resetArtifactToModel(artifactId);
      const outcome = await waitForApply(artifactId, ver.version, { agentOffline: preview.agentOffline });
      toastOutcome(toast, t, t('config.done.reset'), preview.agentName, outcome);
      onDone();
    } catch (err) {
      setRunError(errMessage(err, t('config.resetFailed')));
    } finally {
      setBusy(false);
    }
  }

  const current = preview ? t('config.versionN', { n: preview.artifact.live_version }) : '';
  // The change in words above the diff: "port 3002 → 3001, Force HTTPS on".
  const summary = preview?.exact ? changeText(describeConfigChange(preview.artifact.content, preview.content), t) : '';
  return (
    <Modal
      open={open}
      onClose={() => { if (!busy) onClose(); }}
      title={t('config.resetTitle')}
      wide={!!preview?.exact}
      footer={
        <>
          <Button variant="secondary" onClick={onClose} disabled={busy}>{t('common.cancel')}</Button>
          <Button onClick={confirm} loading={busy} disabled={!preview} data-autofocus>
            {busy && preview ? t('config.applyingShort', { agent: preview.agentName }) : t('config.resetToModel')}
          </Button>
        </>
      }
    >
      {loadError ? (
        <Callout tone="danger">{loadError}</Callout>
      ) : !preview ? (
        <p className="flex items-center justify-center gap-2 py-8 text-sm text-fg-muted"><Spinner /> {t('common.loading')}</p>
      ) : (
        <div className="space-y-3">
          <p className="text-sm leading-relaxed text-fg-muted">
            {preview.exact
              ? t('config.resetSentence', { n: preview.artifact.live_version })
              : t('config.resetNoPreview', { agent: preview.agentName })}
          </p>
          {summary && <p className="text-sm font-medium text-fg">{summary}</p>}
          {preview.exact && (
            <DiffView
              before={preview.artifact.content}
              after={preview.content}
              beforeLabel={current}
              afterLabel={t('config.fromSettings')}
              capHeight={false}
            />
          )}
          {runError && <Callout tone="danger">{runError}</Callout>}
        </div>
      )}
    </Modal>
  );
}

export default ResetToSettingsDialog;
