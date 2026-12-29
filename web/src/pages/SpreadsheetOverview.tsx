import { useState, useCallback } from 'react';
import { useTranslation } from 'react-i18next';
import { Link } from 'react-router-dom';
import { ArrowDown, ArrowUp, ArrowUpDown, CloudOff, ExternalLink } from 'lucide-react';
import { api } from '../lib/api';
import type { Agent, Domain, Server, Zone } from '../lib/types';
import { formatRelativeTime, domainFqdn } from '../lib/utils';
import { usePolling, useTick } from '../lib/usePolling';
import { useAttention } from '../lib/attention';
import { cn } from '../lib/cn';
import { backendApplies, domainBackend, domainServing, domainUrgency, effectiveDomainStatus, type DomainServing } from '../lib/status';
import StatusBadge, { AttentionChips } from '../components/StatusBadge';
import { buttonClass } from '../components/button-styles';
import LoadError, { LoadErrorText } from '../components/LoadError';

interface ServerWithAgent extends Server { agentName: string; agentId: string }
type SortKey = 'fqdn' | 'target' | 'agent' | 'status' | 'synced';

/** Why an agent serves none of its domains, as a label under their status. */
const DOWN_REASON: Partial<Record<DomainServing, string>> = {
  agent_offline: 'attention.agentDown', proxy_down: 'attention.proxyStopped', tunnel_down: 'attention.tunnelDownShort',
};

function SortHeader({ label, sortKey, current, dir, onSort, right, wide }: {
  label: string; sortKey: SortKey; current: SortKey; dir: 1 | -1; onSort: (k: SortKey) => void; right?: boolean; wide?: boolean;
}) {
  const active = current === sortKey;
  const Icon = !active ? ArrowUpDown : dir === 1 ? ArrowUp : ArrowDown;
  return (
    <th
      scope="col"
      aria-sort={active ? (dir === 1 ? 'ascending' : 'descending') : 'none'}
      className={`px-4 py-2 font-medium ${right ? 'text-right' : ''} ${wide ? 'hidden sm:table-cell' : ''}`}
    >
      <button onClick={() => onSort(sortKey)} className={`inline-flex items-center gap-1 rounded hover:text-fg ${active ? 'text-fg' : ''}`}>
        {label}
        <Icon aria-hidden="true" className={`h-3 w-3 ${active ? '' : 'opacity-60'}`} />
      </button>
    </th>
  );
}


/**
 * host:port for a domain's upstream. Server addresses may already carry a port
 * ("10.0.0.5:8080"); then the domain's port is not appended a second time.
 * Bare IPv6 addresses get brackets.
 */
function formatTarget(address: string | undefined, port: number) {
  if (!address) return `:${port}`;
  const colons = (address.match(/:/g) ?? []).length;
  const hasPort = address.startsWith('[') ? address.includes(']:') : colons === 1;
  if (hasPort) return address;
  return colons > 1 && !address.startsWith('[') ? `[${address}]:${port}` : `${address}:${port}`;
}


export default function SpreadsheetOverview() {
  const { t } = useTranslation();
  const [domains, setDomains] = useState<Domain[]>([]);
  const [agents, setAgents] = useState<Agent[]>([]);
  const [zones, setZones] = useState<Zone[]>([]);
  const [allServers, setAllServers] = useState<ServerWithAgent[]>([]);
  const [loaded, setLoaded] = useState(false);
  const [lastOk, setLastOk] = useState<string | null>(null);
  const [failing, setFailing] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const { attention } = useAttention();
  useTick(failing ? 5000 : 30000);
  // Most urgent first by default, so a problem never hides in the middle of a long list.
  const [sort, setSort] = useState<{ key: SortKey; dir: 1 | -1 }>({ key: 'status', dir: 1 });

  const fetchData = useCallback(async () => {
    try {
      const [d, a, z] = await Promise.all([api.listDomains(), api.listAgents(), api.listAllZones()]);
      setDomains(d); setAgents(a); setZones(z);
      const managed = a.filter((ag) => ag.status === 'adopted' || ag.status === 'offline');
      const entries = await Promise.all(managed.map(async (ag) => {
        try { return (await api.listServers(ag.id)).map((s) => ({ ...s, agentName: ag.name, agentId: ag.id })); }
        catch { return [] as ServerWithAgent[]; }
      }));
      setAllServers(entries.flat());
      setLastOk(new Date().toISOString());
      setFailing(false);
      setError(null);
    } catch (err) {
      // Keep the last rows but say they are old; never let them pass for live data.
      setFailing(true);
      setError(err);
    } finally { setLoaded(true); }
  }, []);

  usePolling(fetchData, 30000, { topics: ['domain', 'agent', 'server', 'cert'] });

  const zoneName = (id: string) => zones.find((z) => z.id === id)?.name ?? '';
  const srvOf = (id: string) => allServers.find((s) => s.id === id);
  const fqdn = (d: Domain) => domainFqdn(d.subdomain, zoneName(d.zone_id));
  const target = (d: Domain) => (d.cert_only ? t('domains.modeCertOnly') : formatTarget(srvOf(d.server_id)?.address, d.port));
  const agentOfServer = (sid: string) => agents.find((a) => a.id === srvOf(sid)?.agentId);
  const serving = (d: Domain) => domainServing(d, agentOfServer);
  const shown = (d: Domain) => effectiveDomainStatus(d, serving(d), domainBackend(d, srvOf));

  const val = (d: Domain, k: SortKey): string => {
    switch (k) {
      case 'fqdn': return fqdn(d);
      case 'target': return target(d);
      case 'agent': return srvOf(d.server_id)?.agentName ?? '';
      case 'status': return String(domainUrgency(shown(d)));
      case 'synced': return d.last_synced ?? '';
    }
  };
  const byName = (a: Domain, b: Domain) => fqdn(a).localeCompare(fqdn(b), undefined, { numeric: true });
  const rows = [...domains].sort((a, b) => (val(a, sort.key).localeCompare(val(b, sort.key), undefined, { numeric: true }) * sort.dir) || byName(a, b));
  const toggleSort = (k: SortKey) => setSort((s) => (s.key === k ? { key: k, dir: (s.dir * -1) as 1 | -1 } : { key: k, dir: 1 }));
  // `wide` columns only show from sm up; on phones their values move under the domain name.
  const th = (k: SortKey, label: string, opts?: { right?: boolean; wide?: boolean }) => (
    <SortHeader label={label} sortKey={k} current={sort.key} dir={sort.dir} onSort={toggleSort} right={opts?.right} wide={opts?.wide} />
  );

  if (!loaded) return <div className="py-12 text-center text-sm text-fg-muted">{t('common.loading')}</div>;

  if (!lastOk) {
    return <LoadError error={error} onRetry={() => void fetchData()} what={t('nav.domains')} />;
  }

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        {failing ? (
          <p role="status" className="inline-flex items-center gap-2 text-sm font-medium text-fg-muted">
            <CloudOff aria-hidden="true" className="h-4 w-4 flex-shrink-0" />
            <LoadErrorText error={error} /> · {t('attention.lastUpdate', { time: formatRelativeTime(lastOk) })}
          </p>
        ) : (
          <p className="text-sm font-medium text-fg">
            {t('counts.agents', { count: agents.length })} · {t('counts.domains', { count: domains.length })} · {t('spreadsheet.active', { count: domains.filter((d) => shown(d) === 'active' || shown(d) === 'not_applied').length })}
          </p>
        )}
        <Link to="/domains" className={buttonClass('primary', 'sm')}>{t('nav.domains')}</Link>
      </div>
      <AttentionChips attention={attention} dim={failing} />

      {domains.length === 0 ? (
        <div className="rounded-xl border border-dashed border-border py-12 text-center text-sm text-fg-muted">{t('domains.noneYet')}</div>
      ) : (
        <div className={`overflow-x-auto rounded-xl border border-border bg-surface shadow-card ${failing ? 'opacity-60' : ''}`}>
          <table className="w-full table-fixed text-left text-sm sm:min-w-[40rem]">
            <colgroup>
              <col className="w-[68%] sm:w-[32%]" />
              <col className="hidden w-[22%] sm:table-column" />
              <col className="hidden w-[14%] sm:table-column" />
              <col className="w-[32%] sm:w-[16%]" />
              <col className="hidden w-[16%] sm:table-column" />
            </colgroup>
            <thead className="border-b border-border text-xs text-fg-muted">
              <tr>
                {th('fqdn', t('domains.colDomain'))}
                {th('target', t('domains.colTarget'), { wide: true })}
                {th('agent', t('domains.colAgent'), { wide: true })}
                {th('status', t('domains.colStatus'))}
                {th('synced', t('domains.colSynced'), { right: true, wide: true })}
              </tr>
            </thead>
            <tbody className="divide-y divide-border">
              {rows.map((d) => (
                <tr key={d.id}>
                  <td className="truncate px-4 py-2 font-medium text-fg">
                    <span className="inline-flex max-w-full items-center gap-1.5">
                      <Link to={`/domains?edit=${encodeURIComponent(d.id)}`} className="truncate rounded hover:text-accent hover:underline">
                        {fqdn(d)}
                      </Link>
                      <a
                        href={`https://${fqdn(d)}`}
                        target="_blank"
                        rel="noopener noreferrer"
                        title={t('spreadsheet.openSite', { fqdn: fqdn(d) })}
                        aria-label={t('spreadsheet.openSite', { fqdn: fqdn(d) })}
                        className="flex-shrink-0 rounded p-0.5 text-fg-muted hover:text-accent"
                      >
                        <ExternalLink aria-hidden="true" className="h-3.5 w-3.5" />
                      </a>
                    </span>
                    <span className="mt-0.5 block truncate font-mono text-xs font-normal text-fg-muted sm:hidden">
                      {target(d)} · {srvOf(d.server_id)?.agentName ?? '—'}
                    </span>
                  </td>
                  <td className="hidden truncate px-4 py-2 font-mono text-[13px] text-fg-muted sm:table-cell" title={target(d)}>{target(d)}</td>
                  <td className="hidden truncate px-4 py-2 text-fg-muted sm:table-cell">{srvOf(d.server_id)?.agentName ?? '—'}</td>
                  <td className="px-4 py-2">
                    <StatusBadge status={shown(d)} />
                    {DOWN_REASON[serving(d)] && <span className="mt-0.5 block text-xs font-medium text-danger-fg">{t(DOWN_REASON[serving(d)]!)}</span>}
                    {backendApplies(d, serving(d), domainBackend(d, srvOf)) && (
                      <span className={cn('mt-0.5 block text-xs font-medium', shown(d) === 'degraded' ? 'text-warning-fg' : 'text-danger-fg')}>
                        {domainBackend(d, srvOf)?.path !== undefined && `${domainBackend(d, srvOf)?.path}: `}{t('domains.backend.short')}
                      </span>
                    )}
                  </td>
                  <td className="hidden px-4 py-2 text-right text-xs text-fg-muted sm:table-cell">{d.last_synced ? formatRelativeTime(d.last_synced) : t('time.neverLower')}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
