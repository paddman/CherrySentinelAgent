# Cherry Sentinel v1.2.0

This release updates the Windows agent, Linux .NET agent and Central detection catalog. The default Windows rule file contains 41 rules.

## Downloads

| Package | File |
|---|---|
| Windows x64 Full stack | `CherrySentinel-Setup-1.2.0.exe` |
| Windows x64 Agent and Tray | `CherrySentinel-Agent-Setup-1.2.0.exe` |
| Windows x64 Central | `CherrySentinel-Central-Setup-1.2.0.exe` |
| Linux x64 Agent | `CherrySentinel-Linux-Agent-1.2.0-linux-x64.tar.gz` |

Compare downloads with the SHA-256 checksums in `SHA256SUMS.txt`. Windows installers are unsigned.

## Detection updates

- Six log-only Windows signals report Security log clears, audit policy changes, task updates, Defender detections, disabled real-time protection and changes blocked by tamper protection. These rules do not initiate firewall blocks in IPS mode.
- The Windows agent correlates login failures across polling intervals and checks the source, account, host, timestamps and privilege session. Central checks for five matching failures before classifying a successful login as spray-then-success within an ingest batch.
- The Linux .NET agent checks nginx and Apache request targets for sensitive file probes, encoded traversal, SQL injection and web-shell indicators. HTTP probes no longer request service restarts. The log reader resumes at the next unread line after reaching its poll limit.

## Upgrade

1. Back up the Central database and deployment configuration, especially custom rule and allowlist files. Setup replaces bundled configuration files.
2. Upgrade Central before separate endpoint agents. For a combined installation use Full Setup. Keep the existing Central URL, credentials and certificate settings.
3. Merge local rule changes into the updated defaults and check audit channels on Windows. Review custom Linux log paths. Run the Linux installer from the extracted directory with `sudo bash ./install-agent.sh --host <CENTRAL_IP> --port 7443`.
4. Check the agent version and heartbeat in Central, and verify that the intended rule file was loaded.

## Scope and known limitations

The Windows agent uses at most the latest 5,000 events per evaluation. Defender signals require the Defender Operational channel. The legacy CentOS 6 client is unchanged. The existing SQLite dependency advisory [GHSA-2m69-gcr7-jv3q](https://github.com/advisories/GHSA-2m69-gcr7-jv3q) remains open.
