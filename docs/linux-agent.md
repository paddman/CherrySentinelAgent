# Cherry Sentinel — Linux Agent (full)

Self-contained **linux-x64** agent under systemd. Registers + heartbeats to Central, collects **host metrics** and **application logs**, ships events/alerts via ingest, and runs **allowlisted remediation** (Central actions or local auto-remediate).

## Capabilities

| Area | What |
|------|------|
| **CPU** | `/proc/stat` percent (idle-aware) |
| **RAM** | `/proc/meminfo` used % (MemAvailable) |
| **Disk** | Mount usage via `DriveInfo` (root + volumes) |
| **Network** | `/proc/net/dev` RX/TX bytes/sec |
| **Disk I/O** | `/proc/diskstats` read/write bytes/sec |
| **Load** | `/proc/loadavg` |
| **Logs** | nginx, Apache, PHP-FPM, Docker, Node/PM2, syslog, auth, MySQL, Postgres, Redis, Caddy, Traefik, fail2ban |
| **Detection** | Pattern rules (5xx, SQLi, webshell probes, OOM, SSH fails, disk full, …) |
| **Remediation** | systemctl restart/reload/stop, docker restart, kill PID, iptables block, journal vacuum, diagnostics |

> **Not** “run arbitrary shell as root.” All actions are on a fixed allowlist. Auto-remediate is limited to restarts / journal vacuum with cooldowns.

## Metrics on Central / Dashboard

Heartbeat fields:

- `CpuPercentEstimate` — host CPU %
- `WorkingSetBytes` — host memory **used** bytes (not only agent process)
- `Status` — e.g. `Healthy | cpu=12.3% mem=45.1% disk=/ 62.0% net_rx=… io_r=…`
- `Platform` = `linux`
- Local file: `/var/lib/cherrysentinel/status.json` (or `./data/status.json`)

Threshold alerts (default 90% CPU / mem / disk) → Central ingest as `DetectionAlert`.

## Log paths

Configured in `appsettings.json` → `Linux:LogPaths` (globs supported). Defaults cover common distro layouts. Missing paths are skipped.

### Web and authentication detection

The .NET agent reads nginx and Apache common/combined access logs. Existing installations with a custom `Linux:LogPaths` list can add `/var/log/nginx/access.log`, `/var/log/apache2/access.log` or `/var/log/httpd/access_log` as appropriate. It also recognizes the quoted request field in nginx error logs.

| Signal | What the agent checks |
|--------|-----------------------|
| `LNX_SENSITIVE_FILE_PROBE` | Requests for sensitive files such as `.env`, `.git/config` and cloud credentials |
| `LNX_PATH_TRAV` | Parent-directory traversal and sensitive system paths |
| `LNX_SQLi` | SQL injection patterns in the request target |
| `LNX_WEB_SHELL_PROBE` | Specific shell filenames and execution indicators |
| `LNX_HTTP_5XX` | Server error response without a higher priority request signal |

The analyzer decodes the request target up to twice. Normal WordPress administration, PHP queries, referrers and user agents do not by themselves trigger a web-shell alert. Recognized probes never request a service restart. The HTTP excerpt sent in the event and alert contains only the client IP and status when available. Review the original server log to determine whether a request succeeded. Custom formats may need separate parsing.

Invalid SSH usernames and sudo authentication failures take precedence over the generic SSH failure rule. This applies to the .NET agent. The separate CentOS 6 Go client uses its own parser.

## Optional Apache web rules and CSF

The [Linux web probes extension](../installer/linux/web-probes/README.md) adds editable path rules, grouped Central alerts, and optional temporary web bans with verified CSF reports. Install it separately from the agent on supported Apache hosts. Run `python3 -B -m unittest -v test_web_probes` in `installer/linux/web-probes` to test it offline.

## Remediation actions (from Central)

`POST /api/v1/actions` with `TargetAgentId` = Linux agent id:

| ActionType | Params |
|------------|--------|
| `RestartService` / `StartService` / `StopService` / `ReloadService` | `ServiceName` (e.g. `nginx`, `php8.3-fpm`) |
| `ReloadNginx` | — |
| `RestartDockerContainer` / `DockerRestart` | `ServiceName` = container name |
| `TerminateProcess` | `ProcessId` |
| `BlockSourceIp` / `BlockDestinationIp` | `TargetIp` |
| `BlockPort` / `OpenPort` | `TargetPort`, optional `Protocol` |
| `VacuumJournal` | free journal space (disk pressure) |
| `CollectDiagnostics` | write diag file under `/var/log/cherrysentinel` |
| `QuarantineHost` | restrictive iptables (keeps SSH 22) — use carefully |
| `LogOnly` | audit only |

Auto-remediate (`Linux:AutoRemediate: true`) may restart nginx/php-fpm/docker on matching critical log patterns (15‑minute cooldown per action).

## Install

```bash
tar -xzf CherrySentinel-Linux-Agent-*-linux-x64.tar.gz
cd CherrySentinel-Linux-Agent-*-linux-x64
sudo ./install-agent.sh --host <CENTRAL_IP> --port 7443
```

```bash
systemctl status cherrysentinel-agent
journalctl -u cherrysentinel-agent -f
cat /var/lib/cherrysentinel/status.json
```

Agent needs **root** (or CAP_NET_ADMIN + service control) for iptables and `systemctl` remediation.

## Build (Windows host)

```powershell
cd C:\data_nt\CherrySentinelAgent
.\installer\build-agent-linux.ps1 -Version 1.0.12
```

## Config keys

| Key | Default |
|-----|---------|
| `Server:Url` | `https://localhost:7443` |
| `Server:HeartbeatIntervalSeconds` | 60 |
| `Linux:MetricsIntervalSeconds` | 30 |
| `Linux:LogScanIntervalSeconds` | 15 |
| `Linux:IngestIntervalSeconds` | 30 |
| `Linux:AutoRemediate` | true |
| `Linux:CpuAlertPercent` | 90 |
| `Linux:MemAlertPercent` | 90 |
| `Linux:DiskAlertPercent` | 90 |
