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
}

// Ordered by group, so TOPICS doubles as the reading order for previous/next links.
export const TOPICS: Topic[] = [
  { slug: 'getting-started', title: 'Getting started', group: 'start', blurb: 'The two-step setup, end to end.' },
  { slug: 'cloudflare-token', title: 'Cloudflare API token', group: 'start', blurb: 'Exactly which permissions, and where to click.' },
  { slug: 'rfc2136', title: 'RFC 2136 DNS servers', group: 'start', blurb: 'BIND, PowerDNS and others with a TSIG key.' },
  { slug: 'desec-token', title: 'deSEC API token', group: 'start', blurb: 'Token, scoping policies, minimum TTL and rate limits.' },
  { slug: 'cloudflare-tunnel', title: 'Cloudflare Tunnel', group: 'start', blurb: 'Tunnel edges for agents without open ports.' },
  { slug: 'powerdns', title: 'PowerDNS (HTTP API)', group: 'start', blurb: 'API key, web server access and zones of a PowerDNS server.' },
  { slug: 'hetzner-token', title: 'Hetzner DNS API token', group: 'start', blurb: 'A Read & Write token of the project that holds the zones.' },
  { slug: 'agents', title: 'Agents', group: 'concepts', blurb: 'Register, approve, and manage edge servers.' },
  { slug: 'servers', title: 'Servers', group: 'concepts', blurb: 'Backends an agent forwards to, and config suggestions.' },
  { slug: 'domains', title: 'Domains', group: 'concepts', blurb: 'Proxy a subdomain to a server, plus advanced config.' },
  { slug: 'certificates', title: 'Certificates', group: 'concepts', blurb: 'HTTPS certificates: states, renewal, failures, staging.' },
  { slug: 'error-pages', title: 'Error pages', group: 'concepts', blurb: 'A proper page instead of a bare 502, 503 or 504.' },
  { slug: 'maintenance', title: 'Maintenance mode', group: 'concepts', blurb: 'A 503 maintenance page for a domain, with an allow list and end time.' },
  { slug: 'dns-modes', title: 'DNS modes', group: 'concepts', blurb: 'Static vs DDNS — which to choose.' },
  { slug: 'failover', title: 'Failover', group: 'concepts', blurb: 'Move a domain to a backup agent when its agent goes down.' },
  { slug: 'agent-upgrades', title: 'Agent upgrades', group: 'operations', blurb: 'Upgrade agents from the dashboard, safely and one at a time.' },
  { slug: 'nightly-builds', title: 'Nightly builds', group: 'operations', blurb: 'Test what comes next, from the dev branch.' },
  { slug: 'server-discovery', title: 'Server discovery (Proxmox)', group: 'operations', blurb: 'Import VMs and containers from Proxmox VE as servers.' },
  { slug: 'existing-proxies', title: 'Managing existing proxies', group: 'operations', blurb: 'Built-in vs Existing, and the apply-code flow.' },
  { slug: 'existing-proxy-permissions', title: 'Existing-mode permissions', group: 'operations', blurb: 'Least-privilege grants for nginx/Apache, no blanket sudo.' },
  { slug: 'agent-instances', title: 'Agent instances', group: 'operations', blurb: 'A second agent with its own orchestrator on a shared nginx or Apache.' },
  { slug: 'agent-instances-move', title: 'Moving a hand-built agent', group: 'operations', blurb: 'Turn a second agent you set up by hand into an instance.' },
  { slug: 'config', title: 'Config, history and drift', group: 'operations', blurb: 'Versions, manual configs, host changes and restores.' },
  { slug: 'activity', title: 'Activity', group: 'operations', blurb: 'What happened, filtered to problems or one object.' },
  { slug: 'notifications', title: 'Notifications', group: 'operations', blurb: 'Alerts to a webhook, ntfy, Discord or Slack.' },
  { slug: 'security', title: 'Security', group: 'operations', blurb: 'Passwords, tokens, API keys, agent trust.' },
  { slug: 'backup', title: 'Backup & restore', group: 'operations', blurb: 'Back up the orchestrator and bring it back on a new host.' },
  { slug: 'cli', title: 'CLI', group: 'reference', blurb: 'Headless setup and the apply-code flow from a shell.' },
  { slug: 'glossary', title: 'Glossary', group: 'reference', blurb: 'Every term in one place.' },
  { slug: 'agent-reachability', title: "Agent can't connect", group: 'troubleshooting', blurb: 'Fix the #1 setup snag: the orchestrator URL.' },
  { slug: 'troubleshooting', title: 'Troubleshooting', group: 'troubleshooting', blurb: 'The problems people actually hit, and where to look.' },
];

export const DEFAULT_SLUG = 'getting-started';

export function getTopic(slug?: string): Topic {
  return TOPICS.find((t) => t.slug === slug) ?? TOPICS.find((t) => t.slug === DEFAULT_SLUG)!;
}

/* ---------- links between pages ---------- */

/** A place in the wiki: a page and, when `anchor` is set, a heading on it. */
export interface HelpTarget { slug: string; anchor: string }

const pageSlug = (path: string) => path.replace(/^\/help(\/|$)/, '').replace(/^\.\//, '').replace(/\.md$/, '');

/**
 * Splits an internal wiki link ("agents", "agents#dns-anchor-fqdn",
 * "agents.md#dns-anchor-fqdn" or "#section" on the page `current`).
 */
export function parseHelpLink(href: string, current: string): HelpTarget {
  const hash = href.indexOf('#');
  const path = hash < 0 ? href : href.slice(0, hash);
  return { slug: pageSlug(path) || current, anchor: hash < 0 ? '' : anchorId(href.slice(hash)) };
}

/**
 * The router target of an internal wiki link on the help page. "#section"
 * stays as it is, which the router resolves against the open page; an absolute
 * path is used unchanged.
 */
export function helpLinkTo(href: string): string {
  if (href.startsWith('#') || href.startsWith('/')) return href;
  const { slug, anchor } = parseHelpLink(href, DEFAULT_SLUG);
  return `/help/${slug}${anchor && `#${anchor}`}`;
}

/** The heading id a URL hash names; '' for none or a malformed escape. */
export function anchorId(hash: string): string {
  try {
    return decodeURIComponent(hash.replace(/^#/, ''));
  } catch {
    return '';
  }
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

let contentLoad: Promise<Record<string, string>> | null = null;

/**
 * The Markdown of every page (about 150 kB), loaded on first use: most
 * sessions never open the help, and topic titles above are enough for the
 * command palette and the help menu.
 */
export function loadWikiContent(): Promise<Record<string, string>> {
  contentLoad ??= import('./wiki-content').then((m) => m.WIKI_CONTENT).catch((err: unknown) => {
    contentLoad = null; // let the next attempt try again
    throw err;
  });
  return contentLoad;
}
