import { useTranslation } from 'react-i18next';
import type { Agent } from '../lib/types';
import { agentHostInstance, agentRemovalCommand } from '../lib/recovery-ui';
import { CommandBlock } from './CommandBlock';
import Callout from './Callout';
import { useHelp } from './help-context';

/**
 * What to do on the host after an agent was deleted. `nurproxy-agent uninstall`
 * only knows the host's default agent, which can belong to somebody else, so
 * it is shown only to an agent that reported to be that one.
 */
export default function AgentRemoval({ agent }: { agent: Pick<Agent, 'instance' | 'instance_reported'> }) {
  const { t } = useTranslation();
  const { openHelp } = useHelp();
  const name = agentHostInstance(agent);
  const command = agentRemovalCommand(agent);
  const guide = (page: string, label: string) => (
    <button type="button" onClick={() => openHelp(page)} className="mt-2 text-sm font-medium underline underline-offset-2">{label}</button>
  );
  if (name === '') return <CommandBlock text={command} label={t('agents.delete.thenOnHost')} />;
  if (name === undefined) {
    return (
      <Callout tone="warning">
        <p>{t('agents.delete.unknownInstance')}</p>
        <div className="mt-3"><CommandBlock text={command} label={t('agents.delete.listServices')} /></div>
        {guide('agents#deleting-an-agent', t('agents.delete.unknownGuide'))}
      </Callout>
    );
  }
  return (
    <Callout tone="warning">
      <p>{t('agents.delete.namedInstance', { name })}</p>
      <div className="mt-3"><CommandBlock text={command} label={t('agents.delete.thenStopInstance')} /></div>
      {guide('agent-instances#removing-an-instance', t('agents.delete.namedGuide'))}
    </Callout>
  );
}
