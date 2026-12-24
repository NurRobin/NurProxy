// The wiki pages as raw Markdown, split from wiki.ts so they load only when help opens.
import gettingStarted from '../../../wiki/getting-started.md?raw';
import cloudflareToken from '../../../wiki/cloudflare-token.md?raw';
import rfc2136Doc from '../../../wiki/rfc2136.md?raw';
import desecToken from '../../../wiki/desec-token.md?raw';
import hetznerToken from '../../../wiki/hetzner-token.md?raw';
import powerdnsDoc from '../../../wiki/powerdns.md?raw';
import cloudflareTunnel from '../../../wiki/cloudflare-tunnel.md?raw';
import agentReachability from '../../../wiki/agent-reachability.md?raw';
import dnsModes from '../../../wiki/dns-modes.md?raw';
import domainsDoc from '../../../wiki/domains.md?raw';
import failoverDoc from '../../../wiki/failover.md?raw';
import agentsDoc from '../../../wiki/agents.md?raw';
import agentUpgrades from '../../../wiki/agent-upgrades.md?raw';
import nightlyBuilds from '../../../wiki/nightly-builds.md?raw';
import existingProxies from '../../../wiki/existing-proxies.md?raw';
import existingProxyPermissions from '../../../wiki/existing-proxy-permissions.md?raw';
import agentInstances from '../../../wiki/agent-instances.md?raw';
import agentInstancesMove from '../../../wiki/agent-instances-move.md?raw';
import configDoc from '../../../wiki/config.md?raw';
import security from '../../../wiki/security.md?raw';
import glossary from '../../../wiki/glossary.md?raw';
import serversDoc from '../../../wiki/servers.md?raw';
import serverDiscovery from '../../../wiki/server-discovery.md?raw';
import troubleshooting from '../../../wiki/troubleshooting.md?raw';
import cli from '../../../wiki/cli.md?raw';
import notifications from '../../../wiki/notifications.md?raw';
import backup from '../../../wiki/backup.md?raw';
import certificates from '../../../wiki/certificates.md?raw';
import errorPages from '../../../wiki/error-pages.md?raw';
import maintenanceDoc from '../../../wiki/maintenance.md?raw';
import activityDoc from '../../../wiki/activity.md?raw';

/** Markdown source by topic slug. */
export const WIKI_CONTENT: Record<string, string> = {
  'getting-started': gettingStarted,
  'cloudflare-token': cloudflareToken,
  'rfc2136': rfc2136Doc,
  'desec-token': desecToken,
  'hetzner-token': hetznerToken,
  'powerdns': powerdnsDoc,
  'cloudflare-tunnel': cloudflareTunnel,
  'agents': agentsDoc,
  'servers': serversDoc,
  'domains': domainsDoc,
  'certificates': certificates,
  'error-pages': errorPages,
  'maintenance': maintenanceDoc,
  'dns-modes': dnsModes,
  'failover': failoverDoc,
  'agent-upgrades': agentUpgrades,
  'nightly-builds': nightlyBuilds,
  'server-discovery': serverDiscovery,
  'existing-proxies': existingProxies,
  'existing-proxy-permissions': existingProxyPermissions,
  'agent-instances': agentInstances,
  'agent-instances-move': agentInstancesMove,
  'config': configDoc,
  'activity': activityDoc,
  'notifications': notifications,
  'security': security,
  'backup': backup,
  'cli': cli,
  'glossary': glossary,
  'agent-reachability': agentReachability,
  'troubleshooting': troubleshooting,
};
