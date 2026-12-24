<div align="center">

<img src="web/public/favicon.svg" width="88" alt="" />

# NurProxy

**Subdomain mit HTTPS in Sekunden, auf deinen eigenen Servern.**

[English](README.md) · **Deutsch**

[![Release](https://img.shields.io/github/v/release/NurRobin/NurProxy?style=flat-square&color=bd5a2c&label=release)](https://github.com/NurRobin/NurProxy/releases) [![Lizenz: MIT](https://img.shields.io/badge/lizenz-MIT-2b2622?style=flat-square)](LICENSE) [![Plattformen](https://img.shields.io/badge/l%C3%A4uft%20auf-Linux%20%C2%B7%20macOS%20%C2%B7%20FreeBSD%20%C2%B7%20Docker-2b2622?style=flat-square)](#installieren) [![DNS](https://img.shields.io/badge/dns-Cloudflare%20%C2%B7%20deSEC%20%C2%B7%20Hetzner%20%C2%B7%20PowerDNS%20%C2%B7%20RFC%202136-2b2622?style=flat-square)](#dns-provider)

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/media/hero-dark.webp" />
  <img src="docs/media/hero-light.webp" width="880" alt="Ein Formular namens New domain wird ausgefüllt: Subdomain immich, Server docker-01, Port 2283. Nach dem Klick auf Create werden drei Schritte nacheinander abgehakt: DNS-Eintrag, Let's-Encrypt-Zertifikat, Proxy-Route. Danach steht https://immich.example.com als aktiv da." />
</picture>

[Installieren](#installieren) · [Erste Schritte](wiki/getting-started.md) · [Doku](#doku) · [CLI](wiki/cli.md) · [Sicherheit](wiki/security.md) · [Changelog](CHANGELOG.md)

</div>

## Warum

- Ein Formular pro Subdomain statt DNS-Panel, SSH und Proxy-Config
- Let's-Encrypt-Zertifikate, ohne Port 80 zu öffnen
- Läuft auf deinen Servern: Homelab, VPS oder beides zugleich
- Arbeitet mit dem nginx oder Apache, den du schon hast
- Kein Konto, kein Cloud-Dienst, MIT

## So geht's

1. **Installieren:** einmal den Orchestrator. Er ist das Dashboard und hält die Zugangsdaten deines DNS-Providers.
2. **Agent hinzufügen:** auf jedem Server, der Traffic annehmen soll, und im Dashboard freigeben.
3. **Domain anlegen:** Subdomain, Server, Port.
4. **Fertig:** Der DNS-Eintrag steht, das Zertifikat ist ausgestellt, der Proxy liefert die Seite aus.

Dein DNS-Token verlässt den Orchestrator nie. Agents bekommen Routen und Zertifikate, sonst nichts.

## Funktionen

**Domains.** Subdomain, Server und Port reichen. WebSocket, erzwungenes HTTPS, Basic Auth, IP-Listen, Rate-Limits und Header sind Schalter im selben Dialog. Wer mehr braucht, bearbeitet die Config im Format des Proxys.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/media/domains-dark.webp" />
  <img src="docs/media/domains-light.webp" width="880" alt="Der Dialog Create domain mit Subdomain immich, Zone example.com, Server docker-01 am Agent homelab und Port 2283, dahinter die Domainliste." />
</picture>

**Agents.** Ein Agent pro Server. Er startet einen eigenen Caddy-Prozess (Caddy 2.7 oder neuer, auf dem Host installiert; im Docker-Image ist er enthalten) oder steuert den nginx oder Apache, der schon installiert ist. Agents, die mit dem Installskript eingerichtet wurden, lassen sich aus dem Dashboard aktualisieren.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/media/agents-dark.webp" />
  <img src="docs/media/agents-light.webp" width="880" alt="Die Seite Agents mit drei Agents: homelab, office und vps-fra. Der Agent homelab ist online und zeigt seine vier Server und sechs aktiven Domains." />
</picture>

<table>
<tr>
<td width="50%" valign="top"><b>Zertifikate.</b> Zentral über DNS-01 ausgestellt, vor Ablauf erneuert, an den Agent verteilt. Importieren und herunterladen geht auch.</td>
<td width="50%" valign="top"><b>Aktivität.</b> Wer was geändert hat und was schiefging, lesbar und filterbar. Meldungen gehen an ntfy, Discord, Slack oder einen Webhook.</td>
</tr>
<tr>
<td width="50%">
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/media/certificates-dark.webp" />
  <img src="docs/media/certificates-light.webp" alt="Die Seite Certificates: zehn Zertifikate mit Zustand, Ablaufdatum und Aussteller." />
</picture>
</td>
<td width="50%">
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/media/activity-dark.webp" />
  <img src="docs/media/activity-light.webp" alt="Die Seite Activity: eine Liste von Ereignissen wie freigegebene Agents und angelegte Domains, mit Filtern für Probleme, Objekte und Zeitraum." />
</picture>
</td>
</tr>
</table>

**Am Handy.** Das Dashboard funktioniert auch in Handybreite, zum Nachsehen vom Sofa aus.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/media/mobile-dark.webp" />
  <img src="docs/media/mobile-light.webp" width="880" alt="Drei Handy-Bildschirme: die Übersicht mit drei Agents online, die Domainliste und die Zertifikatsliste." />
</picture>

Außerdem dabei: Tunnel-Edges für Server ohne offene Ports (über Cloudflare Tunnel), dynamisches DNS für Server mit wechselnder IP, Failover auf einen zweiten Agent, Wartungsmodus und eigene Fehlerseiten, Server-Erkennung aus Proxmox VE, Drift-Erkennung mit Versionsverlauf für jede Config, Erreichbarkeitsprüfung der Backends, eine Prüfung, ob die Ports eines Agents von außen offen sind, Backup und Restore mit einem Befehl, eine [CLI](wiki/cli.md) für das meiste, was das Dashboard kann, und ein MCP-Endpunkt zum Einschalten. Das Dashboard gibt es auf Englisch und Deutsch.

Die Screenshots stammen aus der eingebauten Dry-run-Sandbox (`make dev-sandbox`) mit erfundenen Namen. Deshalb steht als Aussteller der Zertifikate „NurProxy dry-run“; eine echte Installation zeigt dort Let's Encrypt.

## Läuft schon nginx oder Apache?

Dann bleibt er. Der Agent erkennt den installierten Proxy und bietet an, ihn zu verwalten: Er schreibt eigene `nurproxy-*.conf`-Dateien, testet und lädt den Dienst neu und lässt deine handgeschriebenen vHosts in Ruhe. Es gibt keinen zweiten Proxy davor und keinen Portkonflikt. Ändert jemand eine erzeugte Datei auf dem Host, zeigt das Dashboard den Unterschied, und du übernimmst ihn oder setzt ihn zurück. Anleitung: [Bestehende Proxys verwalten](wiki/existing-proxies.md).

## DNS-Provider

| Provider | Was er braucht |
|---|---|
| Cloudflare | [API-Token](wiki/cloudflare-token.md) |
| deSEC | [API-Token](wiki/desec-token.md) |
| Hetzner DNS | [API-Token](wiki/hetzner-token.md) des Projekts, in dem die Zonen liegen |
| PowerDNS | [HTTP-API und ihren Schlüssel](wiki/powerdns.md) |
| BIND, Knot DNS und andere Server, die signierte Updates annehmen | [RFC 2136 mit einem TSIG-Schlüssel](wiki/rfc2136.md) |

## Grenzen

- **Andere DNS-Provider werden nicht unterstützt.** Die Provider-Schnittstelle ist als Plugin gebaut, es lässt sich also einer ergänzen.
- **Eine öffentliche Seite braucht offene Ports oder einen Cloudflare Tunnel.** Ohne Tunnel müssen Besucher den Agent auf Port 80 und 443 erreichen. Hinter CGNAT, DS-Lite oder einer geschlossenen Firewall kann der Agent stattdessen eine [Tunnel-Edge](wiki/cloudflare-tunnel.md) sein. Eine andere Tunnelart gibt es nicht. Das geht mit Zonen, die bei Cloudflare im Konto des Tunnels liegen, Cloudflare sieht den Traffic unverschlüsselt, und Failover und Wildcard-Domains funktionieren damit nicht.
- **Auf dem nackten Zonennamen** (`example.com` selbst) bekommt nur Cloudflare einen CNAME. Bei den anderen Providern stehen dort A/AAAA-Einträge mit den Adressen des Agents.
- **Kein Windows.** Nimm WSL2, eine Linux-VM oder Docker. Agents auf macOS und FreeBSD sind experimentell.

## Installieren

**Orchestrator**, auf dem Host, an dem du dich anmeldest:

```sh
curl -fsSL https://raw.githubusercontent.com/NurRobin/NurProxy/main/scripts/install.sh \
  | sh -s -- orchestrator --port 8080
```

Öffne `http://dein-server:8080`. Die Einrichtung fragt nach dem einmaligen Setup-Token aus dem Log des Orchestrators oder aus `/var/lib/nurproxy/setup-token` ([warum](wiki/security.md#first-launch-the-setup-token)), danach nach den Zugangsdaten deines [DNS-Providers](#dns-provider).

**Agent**, auf jedem Server, der Traffic ausliefern soll:

```sh
curl -fsSL https://raw.githubusercontent.com/NurRobin/NurProxy/main/scripts/install.sh \
  | sh -s -- agent --orchestrator http://orchestrator-ip:8080 --fqdn edge1.example.com
```

Der Agent taucht im Dashboard zur Freigabe auf. Die Orchestrator-URL muss vom Rechner des Agents aus erreichbar sein, nicht von deinem Browser. Der ganze Ablauf steht in [Erste Schritte](wiki/getting-started.md).

<details>
<summary><b>Docker</b></summary>

```sh
# Orchestrator
docker run -d -p 8080:8080 -v nurproxy-data:/data ghcr.io/nurrobin/nurproxy

# Agent (Host-Netzwerk, damit Caddy :80/:443 binden kann)
docker run -d --network host \
  -v nurproxy-agent-data:/data \
  -e NP_ORCHESTRATOR=http://orchestrator-ip:8080 \
  -e NP_FQDN=edge1.example.com \
  ghcr.io/nurrobin/nurproxy-agent
```

Oder [`deploy/docker-compose.yml`](deploy/docker-compose.yml): `docker compose -f deploy/docker-compose.yml up -d`.

</details>

<details>
<summary><b>Pakete: deb, rpm, Homebrew, AUR, einzelnes Binary</b></summary>

```sh
sudo dpkg -i nurproxy_*_linux_amd64.deb      # Debian, Ubuntu (oder nurproxy-agent_*.deb)
sudo rpm -i nurproxy-*.x86_64.rpm            # RHEL, Fedora
brew install NurRobin/tap/nurproxy           # macOS (oder nurproxy-agent)
yay -S nurproxy-bin                          # Arch (oder nurproxy-agent-bin)
```

Pakete und Tarballs liegen auf der [Release-Seite](https://github.com/NurRobin/NurProxy/releases/latest). Das Orchestrator-Paket startet von selbst. Das Agent-Paket installiert seinen Dienst deaktiviert; `sudo nurproxy-agent setup` fragt nach der Orchestrator-URL und dem FQDN des Agents und startet ihn. Für Updates über `apt` oder `dnf` das signierte Repository von [nurrobin.github.io/NurProxy](https://nurrobin.github.io/NurProxy) eintragen.

Ohne Paketmanager: Tarball entpacken und `./nurproxy --port 8080` oder `./nurproxy-agent --orchestrator <URL> --fqdn <host.zone>` starten.

Entfernen: `sudo nurproxy uninstall` oder `sudo nurproxy-agent uninstall` (`--purge` löscht auch die Daten, aber nie die benannter Agent-Instanzen).

Nightly-Builds aus `dev` zum Testen: apt-Suite `nightly` oder `install.sh --channel nightly`, siehe [Nightly builds](wiki/nightly-builds.md).

</details>

| System | amd64 | arm64 | armv7 | Hinweise |
|---|:---:|:---:|:---:|---|
| Linux | ja | ja | ja | systemd oder OpenRC, `.deb` und `.rpm` |
| macOS | ja | ja | | launchd; Agent experimentell |
| FreeBSD | ja | ja | | rc.d, auch OPNsense, pfSense, TrueNAS; Agent experimentell |

Beide Programme sind einzelne Binaries ohne Laufzeitabhängigkeiten. Bei mir (drei Agents, 46 Domains) braucht der Orchestrator etwa 35 MB Arbeitsspeicher, ein Agent 20 bis 25 MB.

## Doku

Das Wiki ist auf Englisch.

| Thema | Seite |
|---|---|
| Erster Start, Schritt für Schritt | [Getting started](wiki/getting-started.md) |
| Domains und Routen-Einstellungen | [Domains](wiki/domains.md) |
| Agents, Upgrades, Erreichbarkeit | [Agents](wiki/agents.md) · [Upgrades](wiki/agent-upgrades.md) · [Reachability](wiki/agent-reachability.md) |
| nginx und Apache | [Existing proxies](wiki/existing-proxies.md) · [Permissions](wiki/existing-proxy-permissions.md) · [Agent instances](wiki/agent-instances.md) |
| Zertifikate: ausstellen, importieren, übernehmen, herunterladen | [Certificates](wiki/certificates.md) |
| DNS-Provider verbinden | [Cloudflare](wiki/cloudflare-token.md) · [deSEC](wiki/desec-token.md) · [Hetzner](wiki/hetzner-token.md) · [PowerDNS](wiki/powerdns.md) · [RFC 2136](wiki/rfc2136.md) |
| DNS-Modi und dynamisches DNS | [DNS modes](wiki/dns-modes.md) |
| Server ohne offene Ports | [Cloudflare Tunnel](wiki/cloudflare-tunnel.md) |
| Fehlerseiten und Wartungsmodus | [Error pages](wiki/error-pages.md) · [Maintenance](wiki/maintenance.md) |
| Server und Proxmox-Erkennung | [Servers](wiki/servers.md) · [Discovery](wiki/server-discovery.md) |
| Failover | [Failover](wiki/failover.md) |
| Meldungen | [Notifications](wiki/notifications.md) |
| Kommandozeile und Betrieb ohne Dashboard | [CLI](wiki/cli.md) |
| Einstellungen und Umgebungsvariablen | [Configuration](wiki/config.md) |
| Backup und Restore | [Backup](wiki/backup.md) |
| Was worauf zugreifen kann | [Security](wiki/security.md) |
| Wenn etwas hängt | [Troubleshooting](wiki/troubleshooting.md) · [Glossary](wiki/glossary.md) |

## Ausprobieren, ohne etwas anzufassen

`make dev-sandbox` startet Orchestrator und Agents im Dry-run auf deinem Rechner: Die ganze Steuerung läuft, DNS- und Let's-Encrypt-Aufrufe werden simuliert, nichts bindet Port 80 oder 443 und nichts braucht root. `AGENTS=3 make dev-sandbox` ergibt eine kleine Flotte. Braucht Go 1.26 und Node. Details in [CONTRIBUTING.md](CONTRIBUTING.md#sandbox--dry-run-mode).

## Mitmachen

Fehlerberichte, DNS-Provider und Proxy-Backends sind willkommen. Provider, Proxy-Backends und Meldungsformate sind als Plugins gebaut, ein neuer greift also nicht in den Kern ein. Einrichtung und Konventionen: [CONTRIBUTING.md](CONTRIBUTING.md). Releases: [RELEASING.md](RELEASING.md).

## Lizenz

MIT ([LICENSE](LICENSE)). Gebaut mit Go, SQLite ohne CGo, React und Tailwind für das Dashboard, [lego](https://github.com/go-acme/lego) für ACME und Caddy als eingebautem Proxy.
