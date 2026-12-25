# Detection Rules

The Windows agent ships with [config/rules.json](../config/rules.json). The alternate [rules/default-rules.json](../rules/default-rules.json) contains the shared rules without the IIS extensions. The three embedded emergency rules only cover password spray, brute force and failure followed by success. Check the startup log for the loaded path and rule count.

## Windows audit and Defender signals

| Rule | Channel | Event | Severity | Review |
|------|---------|-------|----------|--------|
| `SECURITY_LOG_CLEARED` | Security | 1102 | Critical | Who cleared the Security log and when |
| `AUDIT_POLICY_CHANGED` | Security | 4719 | Medium | Audit changes against approved policy updates |
| `SCHEDULED_TASK_UPDATED` | Security | 4702 | Medium | Task name, actor and approved deployment schedule |
| `DEFENDER_THREAT_DETECTED` | Defender | 1116 | High | Detected malware or unwanted software and remediation status |
| `DEFENDER_REALTIME_DISABLED` | Defender | 5001 | High | Whether another security product or maintenance explains the change |
| `DEFENDER_TAMPER_BLOCKED` | Defender | 5013 | High | A change that tamper protection **blocked** |

Defender refers to `Microsoft-Windows-Windows Defender/Operational`. These six rules require an exact channel match, ignoring case, and set `logOnly: true`. They log alerts even in IPS mode without triggering firewall changes. Event numbers from other channels do not qualify. Evidence includes channel, record ID, provider, actor and task name when available. For 1116, `status` and `subStatus` carry the threat name and ID when available. The collector omits raw task-update and Defender XML to avoid forwarding task arguments and URL paths. Use the record ID to look up the original event on the host.

The collector needs access to the corresponding channels and the host must generate the applicable audit events. Hosts without the Defender channel skip it. Changes to policy or tasks can be legitimate. Validate them before escalating.

### Upgrade and verification

Deploy a rebuilt agent with its matching rule file. If using a custom `Detection:RulesPath`, merge the new entries and update the privilege rule's match fields. Restart the agent. Check the service logs for the loaded rules file and active EventLogWatcher channels. A rebuilt Central includes the new catalog entries. To test without changing production logs or protection, run `dotnet test tests/CherrySentinel.Detection.Tests` with the SDK in `global.json`.

### Event sources

Microsoft documents [Security log clears](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-1102), [audit policy changes](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4719), [scheduled task updates](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4702) and [Defender events](https://learn.microsoft.com/en-us/defender-endpoint/troubleshoot-microsoft-defender-antivirus).

## Engine capabilities

- Sliding time windows. The agent reads up to the latest 5,000 records over the longest configured window. Very busy hosts may reach the record cap first. Overlapping snapshots count each event once per window. A match requires fresh contributing evidence. Replay tracking is in memory and resets on service restart.
- Event count thresholds
- Distinct username / source / destination counts
- Source & destination grouping
- Allowlist (usernames, source IPs)
- Severity
- Cooldown / suppression
- Evidence attachment (JSON sample of contributing events)

## Default rules

### INTERNAL_PASSWORD_SPRAY — High

Within **5 minutes**: same source, same destination, ≥**20** failed logons (4625), ≥**5** distinct usernames.

### DISTRIBUTED_PASSWORD_SPRAY — Critical

Within **10 minutes**: same destination, ≥**3** distinct sources, ≥**50** total failed logons.

### BRUTE_FORCE_SINGLE_ACCOUNT — High

Within **5 minutes**: same source, same destination, same username, ≥**20** failed logons.

### SPRAY_THEN_SUCCESS — Critical

Within **15 minutes**, at least **5** distinct 4625 failures must precede a 4624 on the same agent and host. The source IP and username must be present and match. If both domains are known, they must agree.

### PRIVILEGED_LOGON_AFTER_FAILURES — Critical

Within **15 minutes**, at least **3** failures must precede a successful logon for the same source and account. The agent links a 4672 on the same host and account within two minutes using the [4624 target logon ID](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4624) and [4672 subject logon ID](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4672). If only one ID is present, the events do not match. When both IDs are absent, 4672 must occur at or after 4624. The 25-event evidence sample retains the final logon and matching privilege event.

### SUSPICIOUS_ACCOUNT_NAMES — Medium

Usernames in:  
`123, admin, admin1, administrator, guest, root, www, wwwroot, db, web, data, test, oracle, postgres`  

**Name alone never alerts** — requires volume in window (`minEventCount`).

### MULTIPLE_INTERNAL_TARGETS — High

Within **10 minutes**, one host opens connections to ≥**5** distinct destinations on auth-related ports:  
`22, 23, 80, 135, 139, 443, 445, 1433, 3306, 3389, 5985, 5986`.

## Customizing

Edit the JSON at `Detection:RulesPath` and restart the agent. Add entries inside the `rules` array.

```json
{
  "id": "CUSTOM_RULE",
  "enabled": true,
  "severity": "High",
  "eventIds": [4625],
  "windowMinutes": 5,
  "minEventCount": 10
}
```
