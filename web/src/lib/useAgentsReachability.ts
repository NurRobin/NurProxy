import { useCallback, useState } from 'react';
import { api, ApiError } from './api';
import { reachPollMs } from './reachability';
import type { AgentReachability } from './types';
import { usePolling } from './usePolling';

/**
 * useAgentsReachability loads the latest results of the given agents, slowly
 * (the checks are hours apart). An orchestrator without the endpoint yields
 * an empty map; a failed request keeps the agent's last result.
 */
export function useAgentsReachability(agentIds: string[]): Record<string, AgentReachability[]> {
  const [byAgent, setByAgent] = useState<Record<string, AgentReachability[]>>({});
  const [unsupported, setUnsupported] = useState(false);
  const key = [...new Set(agentIds)].sort().join(',');
  const load = useCallback(async () => {
    if (unsupported || key === '') return;
    const ids = key.split(',');
    const results = await Promise.allSettled(ids.map((id) => api.getAgentReachability(id)));
    if (results.some((r) => r.status === 'rejected' && r.reason instanceof ApiError && r.reason.status === 404)) {
      setUnsupported(true);
      setByAgent({});
      return;
    }
    setByAgent((prev) => {
      const next: Record<string, AgentReachability[]> = {};
      ids.forEach((id, i) => {
        const r = results[i];
        if (r.status === 'fulfilled') next[id] = r.value.results ?? [];
        else if (prev[id]) next[id] = prev[id];
      });
      return next;
    });
  }, [key, unsupported]);
  usePolling(load, reachPollMs(false));
  return byAgent;
}
