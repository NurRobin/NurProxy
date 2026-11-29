// Canonical install entry point. This is the single source of truth for the
// installer URL shown in the dashboard. When the dedicated install site
// (proxy.nurrobin.de/get) goes live, change INSTALL_URL here and every command
// in the UI follows.
export const INSTALL_URL =
  'https://raw.githubusercontent.com/NurRobin/NurProxy/main/scripts/install.sh';

// Stand-ins for values the user has not entered yet. They are deliberately not
// valid hostnames or URLs, so a command copied with one of them in it fails
// loudly instead of registering an agent under an example domain.
export const ORCHESTRATOR_URL_PLACEHOLDER = '<ORCHESTRATOR_URL>';
export const AGENT_FQDN_PLACEHOLDER = '<EDGE_FQDN>';

// agentInstallCommand renders the one-shot agent install command. The bare
// `agent` subcommand plus passthrough flags is handled by scripts/install.sh.
// The pipe sits on its own line so no line is wider than the URL itself.
// Empty inputs become the placeholders above (see agentInstallPlaceholders).
export function agentInstallCommand(orchestratorUrl: string, fqdn: string): string {
  return (
    `curl -fsSL ${INSTALL_URL} \\\n` +
    `  | sh -s -- agent \\\n` +
    `  --orchestrator ${orchestratorUrl.trim() || ORCHESTRATOR_URL_PLACEHOLDER} \\\n` +
    `  --fqdn ${fqdn.trim() || AGENT_FQDN_PLACEHOLDER}`
  );
}

// agentInstallPlaceholders lists the placeholders agentInstallCommand put in
// for empty inputs. An empty list means the command is ready to run.
export function agentInstallPlaceholders(orchestratorUrl: string, fqdn: string): string[] {
  const missing: string[] = [];
  if (!orchestratorUrl.trim()) missing.push(ORCHESTRATOR_URL_PLACEHOLDER);
  if (!fqdn.trim()) missing.push(AGENT_FQDN_PLACEHOLDER);
  return missing;
}
