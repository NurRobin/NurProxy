import gettingStarted from '../../../wiki/getting-started.md?raw';
import cloudflareToken from '../../../wiki/cloudflare-token.md?raw';
import agentReachability from '../../../wiki/agent-reachability.md?raw';
import dnsModes from '../../../wiki/dns-modes.md?raw';
import domainsDoc from '../../../wiki/domains.md?raw';
import failoverDoc from '../../../wiki/failover.md?raw';
import agentsDoc from '../../../wiki/agents.md?raw';
import agentUpgrades from '../../../wiki/agent-upgrades.md?raw';
import existingProxies from '../../../wiki/existing-proxies.md?raw';
import existingProxyPermissions from '../../../wiki/existing-proxy-permissions.md?raw';
import security from '../../../wiki/security.md?raw';
import glossary from '../../../wiki/glossary.md?raw';
import serversDoc from '../../../wiki/servers.md?raw';
import serverDiscovery from '../../../wiki/server-discovery.md?raw';
import troubleshooting from '../../../wiki/troubleshooting.md?raw';
import cli from '../../../wiki/cli.md?raw';
import notifications from '../../../wiki/notifications.md?raw';
import backup from '../../../wiki/backup.md?raw';
import certificates from '../../../wiki/certificates.md?raw';
import activityDoc from '../../../wiki/activity.md?raw';

/** Sidebar sections. */
export type TopicGroup = 'start' | 'concepts' | 'operations' | 'reference' | 'troubleshooting';

export const TOPIC_GROUPS: TopicGroup[] = ['start', 'concepts', 'operations', 'reference', 'troubleshooting'];

// The docs are English only, so their section titles stay English in every
// UI language instead of mixing German headings with English pages.
export const TOPIC_GROUP_TITLES: Record<TopicGroup, string> = {
  start: 'Getting started',
  concepts: 'Concepts',
  operations: 'Operations',
  reference: 'Reference',
  troubleshooting: 'Troubleshooting',
};

export interface Topic {
  slug: string;
  title: string;
  blurb: string;
  group: TopicGroup;
  content: string;
}

// Ordered by group, so TOPICS doubles as the reading order for previous/next links.
export const TOPICS: Topic[] = [
  { slug: 'getting-started', title: 'Getting started', group: 'start', blurb: 'The two-step setup, end to end.', content: gettingStarted },
  { slug: 'cloudflare-token', title: 'Cloudflare API token', group: 'start', blurb: 'Exactly which permissions, and where to click.', content: cloudflareToken },
  { slug: 'agents', title: 'Agents', group: 'concepts', blurb: 'Register, approve, and manage edge servers.', content: agentsDoc },
  { slug: 'servers', title: 'Servers', group: 'concepts', blurb: 'Backends an agent forwards to, and config suggestions.', content: serversDoc },
  { slug: 'domains', title: 'Domains', group: 'concepts', blurb: 'Proxy a subdomain to a server, plus advanced config.', content: domainsDoc },
  { slug: 'certificates', title: 'Certificates', group: 'concepts', blurb: 'HTTPS certificates: states, renewal, failures, staging.', content: certificates },
  { slug: 'dns-modes', title: 'DNS modes', group: 'concepts', blurb: 'Static vs DDNS — which to choose.', content: dnsModes },
  { slug: 'failover', title: 'Failover', group: 'concepts', blurb: 'Move a domain to a backup agent when its agent goes down.', content: failoverDoc },
  { slug: 'agent-upgrades', title: 'Agent upgrades', group: 'operations', blurb: 'Upgrade agents from the dashboard, safely and one at a time.', content: agentUpgrades },
  { slug: 'server-discovery', title: 'Server discovery (Proxmox)', group: 'operations', blurb: 'Import VMs and containers from Proxmox VE as servers.', content: serverDiscovery },
  { slug: 'existing-proxies', title: 'Managing existing proxies', group: 'operations', blurb: 'Built-in vs Existing, and the apply-code flow.', content: existingProxies },
  { slug: 'existing-proxy-permissions', title: 'Existing-mode permissions', group: 'operations', blurb: 'Least-privilege grants for nginx/Apache, no blanket sudo.', content: existingProxyPermissions },
  { slug: 'activity', title: 'Activity', group: 'operations', blurb: 'What happened, filtered to problems or one object.', content: activityDoc },
  { slug: 'notifications', title: 'Notifications', group: 'operations', blurb: 'Alerts to a webhook, ntfy, Discord or Slack.', content: notifications },
  { slug: 'security', title: 'Security', group: 'operations', blurb: 'Passwords, tokens, API keys, agent trust.', content: security },
  { slug: 'backup', title: 'Backup & restore', group: 'operations', blurb: 'Back up the orchestrator and bring it back on a new host.', content: backup },
  { slug: 'cli', title: 'CLI', group: 'reference', blurb: 'Headless setup and the apply-code flow from a shell.', content: cli },
  { slug: 'glossary', title: 'Glossary', group: 'reference', blurb: 'Every term in one place.', content: glossary },
  { slug: 'agent-reachability', title: "Agent can't connect", group: 'troubleshooting', blurb: 'Fix the #1 setup snag: the orchestrator URL.', content: agentReachability },
  { slug: 'troubleshooting', title: 'Troubleshooting', group: 'troubleshooting', blurb: 'The problems people actually hit, and where to look.', content: troubleshooting },
];

export const DEFAULT_SLUG = 'getting-started';

export function getTopic(slug?: string): Topic {
  return TOPICS.find((t) => t.slug === slug) ?? TOPICS.find((t) => t.slug === DEFAULT_SLUG)!;
}

/* ---------- heading ids, shared by the Markdown renderer and the table of contents ---------- */

export const HEADING = /^(#{1,4})\s+(.*)$/;
export const isFence = (s: string) => s.trim().startsWith('```');

function slugify(s: string) {
  return s.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/(^-|-$)/g, '');
}

/** Returns a function that turns heading text into a unique id within one document. */
export function makeSlugger() {
  const seen = new Map<string, number>();
  return (text: string) => {
    const base = slugify(text) || 'section';
    const n = seen.get(base) ?? 0;
    seen.set(base, n + 1);
    return n === 0 ? base : `${base}-${n}`;
  };
}

/** Drops inline Markdown markers (code, bold, italics) for plain-text use. */
export function stripInline(s: string) {
  return s.replace(/`([^`]+)`/g, '$1').replace(/\*\*([^*]+)\*\*/g, '$1').replace(/\*([^*]+)\*/g, '$1');
}

export interface Heading { id: string; text: string; level: number }

/**
 * Lists the h2/h3 headings of a document with the same ids the Markdown
 * renderer gives them (headings inside code fences are skipped there too).
 */
export function getHeadings(source: string): Heading[] {
  const slug = makeSlugger();
  const out: Heading[] = [];
  let inFence = false;
  for (const line of source.replace(/\r\n/g, '\n').split('\n')) {
    if (isFence(line)) { inFence = !inFence; continue; }
    if (inFence) continue;
    const h = line.match(HEADING);
    if (!h) continue;
    const id = slug(h[2]);
    if (h[1].length === 2 || h[1].length === 3) out.push({ id, text: stripInline(h[2]), level: h[1].length });
  }
  return out;
}
