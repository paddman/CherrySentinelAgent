# Apache web rules for Cherry Sentinel Linux

Optional Python companion for the .NET Linux agent. It reads Apache common or combined access logs under `/var/log/httpd/access_log` and DirectAdmin `/var/log/httpd/domains/*.log` (excluding error logs). The first scan starts at the end of existing files. Every 30 seconds, requests are grouped by rule and source IP. Central receives the IP, rule, time range, counts and status codes over the configured HTTPS ingest connection. The request body, URL and query string stay off the wire.

## Install

For AlmaLinux 9 or a compatible system with systemd, Python 3.9+, and a registered agent. The helper reads the first available `appsettings.json` from `/opt/cherrysentinel-agent` or `/opt/cherrysentinel/agent`. The file must contain AgentId, ComputerName, Server.Url and Server.ApiKey. Central must have a trusted TLS certificate. Use the agent's existing credentials on the host.

Run from the repository root.

```sh
sudo bash installer/linux/web-probes/install.sh
sudo cherrysentinel-rule list
sudo cherrysentinel-rule test /app/.env
sudo journalctl -u cherrysentinel-web-probes.service -n 20
```

The installer preserves existing policy and cursor files. Fresh installs start in detection mode. The timer loads rules from `/etc/cherrysentinel-agent/web-rules.json`. The two supplied rules recognize requests consistent with [CVE-2026-142748](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748) and probes for environment files or Git configuration. A match indicates a request pattern. Confirm the impact using application logs.

## Manage rules

```sh
sudo cherrysentinel-rule add LOCAL-BACKUP-SCAN --title "Backup file probe" --file backup.sql
sudo cherrysentinel-rule test /archives/backup.sql
sudo cherrysentinel-rule disable LOCAL-BACKUP-SCAN
sudo cherrysentinel-rule enable LOCAL-BACKUP-SCAN
sudo cherrysentinel-rule check
```

Use an existing CVE ID or a unique LOCAL- identifier. Repeat `--all` for required terms, `--any` for alternatives, and `--file` for path suffixes. Conditions match a case-folded path after up to two rounds of percent decoding. All supplied groups must match. Central receives event 9010 and one detection alert per group. Failed sends retain the batch and its idempotency key for retry.

## Optional CSF enforcement

Use only with verified source addresses from Apache. Configure trusted proxies correctly and exclude proxy, monitoring, Central and administrator IPs or CIDRs in the `exclude` array of `/etc/cherrysentinel-agent/web-autoblock.json`. The `rules` array controls which enabled rules can block. The installer sets `since` to the initial installation time. Only new matches after the first enforcement scan are eligible.

Requires CSF with lfd, ipset chain_ALLOW and chain_DENY (and chain_6_ALLOW and chain_6_DENY for IPv6), and iptables DENYIN with DROP and the default non-loopback interface selector. The helper checks local addresses, active SSH peers, CSF allow and ignore entries and the DirectAdmin Cloudflare proxy file when present. At the first eligible match it requests an inbound TCP 80,443 ban lasting up to 24 hours from the request. CSF controls ban limits and expiration. The reporter reads verified DROP records from the root enforcement unit's journal and sends event 9011 and an informational LNX_CSF_BLOCK_CONFIRMED summary to Central.

```sh
sudo systemctl enable --now cherrysentinel-web-autoblock.service cherrysentinel-block-report.service
sudo journalctl -u cherrysentinel-web-autoblock.service -u cherrysentinel-block-report.service -n 30
```

To stop new blocks and keep detection running, disable the two optional units. Existing temporary bans follow their CSF expiration times.

```sh
sudo systemctl disable --now cherrysentinel-web-autoblock.service cherrysentinel-block-report.service
```

To stop detection too, run `sudo systemctl disable --now cherrysentinel-web-probes.timer` before removing the agent.
