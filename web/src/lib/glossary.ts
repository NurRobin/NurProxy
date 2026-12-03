/**
 * Short, plain-language definitions surfaced by <HelpTip term="...">.
 * `doc` points at the wiki page that explains the term in full, so the
 * inline tooltip stays a reminder and the wiki does the teaching.
 */
export interface GlossaryEntry {
  term: string;
  short: string;
  doc?: string; // wiki slug, e.g. "glossary"
}

export const glossary: Record<string, GlossaryEntry> = {
  zone: {
    term: 'DNS Zone',
    short: 'A domain you control at your DNS provider (e.g. example.com). NurProxy creates subdomain records inside zones you grant it.',
    doc: 'glossary',
  },
  fqdn: {
    term: 'FQDN',
    short: 'Fully Qualified Domain Name — the complete address of a host, like edge1.example.com. An agent gets an A record at this name; the subdomains you add for it become CNAMEs pointing here.',
    doc: 'glossary',
  },
  ddns: {
    term: 'DDNS',
    short: 'Dynamic DNS. The agent reports its current public IP on an interval, so records follow a server whose IP changes.',
    doc: 'dns-modes',
  },
  'dns-mode': {
    term: 'DNS Mode',
    short: 'Static keeps a fixed IP in DNS. DDNS lets the agent update its record automatically when its IP changes. Tunnel runs its domains through Cloudflare Tunnel, with no open ports.',
    doc: 'dns-modes',
  },
  'anchor-families': {
    term: 'Address families',
    short: 'Which records the agent\'s anchor name gets: A (IPv4), AAAA (IPv6) or both. IPv6 only suits IPv6-only and DS-Lite hosts, but visitors without IPv6 cannot reach their domains.',
    doc: 'dns-modes',
  },
  adoption: {
    term: 'Adopting an agent',
    short: 'Approving a server that has registered itself, so NurProxy trusts it and starts managing its proxy + DNS.',
    doc: 'agents',
  },
  notifications: {
    term: 'Notifications',
    short: 'NurProxy sends a message to your webhook, ntfy topic, Discord or Slack channel when a chosen event happens, also while nobody has the dashboard open.',
    doc: 'notifications',
  },
  reconciler: {
    term: 'Sync (reconciler)',
    short: 'The background loop that keeps DNS records and proxy configs matching your settings. A shorter interval fixes drift sooner and calls your DNS provider more often.',
    doc: 'glossary',
  },
  'server-discovery': {
    term: 'Server discovery',
    short: 'NurProxy asks a source such as Proxmox VE which machines exist and suggests them as servers. Nothing is imported until you pick it.',
    doc: 'server-discovery',
  },
  'proxy-detection': {
    term: 'Detected proxy',
    short: 'A read-only report of any reverse proxy already installed on the host (kind, version, config dir, log paths) plus which process holds :80/:443. NurProxy only observes this — it manages nothing here.',
    doc: 'agents',
  },
  'force-https': {
    term: 'Force HTTPS',
    short: 'Redirect any plain http:// request to https:// automatically.',
    doc: 'domains',
  },
  websocket: {
    term: 'WebSocket',
    short: 'Allow long-lived bidirectional connections (chat, live updates) to pass through the proxy.',
    doc: 'domains',
  },
  'max-body-size': {
    term: 'Max body size',
    short: 'Largest request the proxy will accept, e.g. 100mb. Raise it for large file uploads.',
    doc: 'domains',
  },
  'api-token': {
    term: 'DNS API Token',
    short: 'A scoped key from your DNS provider that lets NurProxy read zones and edit records. Stored encrypted.',
    doc: 'cloudflare-token',
  },
  'admin-api-key': {
    term: 'Admin API key',
    short: 'A Bearer token for NurProxy’s own API, the CLI and (when switched on) the MCP endpoint. Shown once when created. Not a DNS provider token.',
    doc: 'security',
  },
  'orchestrator-url': {
    term: 'Orchestrator URL',
    short: 'The address the agent uses to reach this dashboard. It must be reachable from the agent’s server — not necessarily the URL you use.',
    doc: 'agent-reachability',
  },
  server: {
    term: 'Server (upstream)',
    short: 'A backend address one agent proxies to, like 192.168.1.10. No port here: each domain sets its own. If two agents reach the same backend, add it on both.',
    doc: 'servers',
  },
  agent: {
    term: 'Agent',
    short: 'The NurProxy daemon running on an edge server. It runs Caddy and applies the configs you set here.',
    doc: 'agents',
  },
  'config-artifact': {
    term: 'Config artifact',
    short: 'A versioned unit of proxy config NurProxy manages on a host — built-in Caddy routes or a file. Every change is versioned so you can diff, roll back, and review drift.',
    doc: 'glossary',
  },
};
