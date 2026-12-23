import { useEffect, useState } from 'react';
import { api } from './api';

/**
 * The stored "Address for agents" (agent_url): undefined while it loads, ''
 * when none is set or it could not be read. Callers fall back to the
 * dashboard's own origin (see agentOrchestratorUrl). With enabled false
 * nothing is fetched until it turns true.
 */
export function useAgentUrl(enabled = true): string | undefined {
  const [value, setValue] = useState<string | undefined>(undefined);
  const load = enabled && value === undefined;
  useEffect(() => {
    if (!load) return;
    let live = true;
    api.getAgentUrl().then((v) => { if (live) setValue(v); }, () => { if (live) setValue(''); });
    return () => { live = false; };
  }, [load]);
  return value;
}
