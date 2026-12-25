using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using CherrySentinel.Server.Data;
using CherrySentinel.Shared.Contracts;
using CherrySentinel.Shared.Enums;
using CherrySentinel.Shared.Models;
using Microsoft.Extensions.Options;

namespace CherrySentinel.Server.Correlation;

/// <summary>
/// Correlates destination auth events with source host outbound process/service context.
/// Produces analyst-facing incidents with process/service attribution.
/// </summary>
public sealed class CrossHostCorrelator
{
    private readonly ICentralStore _store;
    private readonly CorrelationOptions _options;
    private readonly ILogger<CrossHostCorrelator> _logger;

    public CrossHostCorrelator(
        ICentralStore store,
        IOptions<CorrelationOptions> options,
        ILogger<CrossHostCorrelator> logger)
    {
        _store = store;
        _options = options.Value;
        _logger = logger;
    }

    public async Task<IReadOnlyList<Incident>> CorrelateAsync(AgentIngestBatch batch, CancellationToken cancellationToken)
    {
        var incidents = new List<Incident>();
        var authEvents = batch.SecurityEvents
            .Where(e => e.EventId is 4624 or 4625 or 4672)
            .Where(e => Known(e.SourceIp))
            .DistinctBy(e => e.GetEventKey())
            .ToList();

        // Also build local-only spray incidents from this batch (destination agent view).
        incidents.AddRange(BuildLocalSprayIncidents(batch, authEvents));

        if (authEvents.Count == 0)
        {
            return incidents;
        }

        var tolerance = TimeSpan.FromSeconds(Math.Max(30, _options.TimestampToleranceSeconds));

        foreach (var group in authEvents.GroupBy(SourceKey))
        {
            var list = group.OrderBy(e => e.TimestampUtc).ToList();
            var sample = list[0];
            var sourceIp = sample.SourceIp!;
            var from = list.Min(e => e.TimestampUtc) - tolerance;
            var to = list.Max(e => e.TimestampUtc) + tolerance;

            IReadOnlyList<NetworkConnectionRecord> outbound;
            try
            {
                var destinationIp = GuessLocalIp(batch) ?? sample.DestinationIp ?? string.Empty;
                outbound = string.IsNullOrWhiteSpace(destinationIp)
                    ? Array.Empty<NetworkConnectionRecord>()
                    : await _store.FindOutboundAsync(destinationIp, sample.DestinationPort, from, to);

                if (!string.IsNullOrWhiteSpace(sourceIp) && outbound.Count > 0)
                {
                    var filtered = outbound
                        .Where(o => string.Equals(o.LocalAddress, sourceIp, StringComparison.OrdinalIgnoreCase))
                        .ToList();
                    if (filtered.Count > 0)
                    {
                        outbound = filtered;
                    }
                }
            }
            catch (Exception ex)
            {
                _logger.LogDebug(ex, "Correlation outbound lookup failed");
                outbound = Array.Empty<NetworkConnectionRecord>();
            }

            var batchOutbound = batch.NetworkConnections
                .Where(n => n.IsNew)
                .Where(n => string.Equals(n.LocalAddress, sourceIp, StringComparison.OrdinalIgnoreCase)
                            || string.Equals(n.RemoteAddress, GuessLocalIp(batch), StringComparison.OrdinalIgnoreCase))
                .ToList();

            var best = outbound.Concat(batchOutbound)
                .OrderByDescending(o => o.TimestampUtc)
                .FirstOrDefault();

            var failed = list.Count(e => e.EventId == 4625);
            var matches = SuccessesAfterFailures(list);
            var success = matches.LastOrDefault();
            var identity = success ?? sample;
            var privileged = list.Any(e => e.EventId == 4672);
            var distinctUsers = list
                .Where(e => e.EventId == 4625 && Known(e.Username))
                .Select(e => e.Username)
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .Count();

            if (failed < 5 && best is null)
            {
                continue;
            }

            var severity = privileged || (failed >= 20 && success is not null)
                ? Severity.Critical
                : failed >= 20
                    ? Severity.High
                    : Severity.Medium;

            var (title, ruleId) = success is not null
                ? ("Password Spray Then Success", "SPRAY_THEN_SUCCESS")
                : distinctUsers >= 5
                    ? ("Internal Password Spray", "INTERNAL_PASSWORD_SPRAY")
                    : ("Cross-host Authentication Activity", "AUTH_ACTIVITY");

            var keyMaterial = $"{sample.AgentId}|{sourceIp}|{sample.ComputerName}|{best?.ProcessId}|{failed}";
            var correlationKey = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(keyMaterial))).ToLowerInvariant()[..24];

            var services = SplitServices(best?.ServiceNames);
            // Keep the terminal logon in bounded samples even for a large spray.
            IEnumerable<SecurityEventRecord> Evidence(int limit) => success is null
                ? list.Take(limit)
                : list.Where(e => e != success).Take(limit - 1).Append(success);
            var incident = new Incident
            {
                IncidentId = correlationKey,
                Title = title,
                RuleId = ruleId,
                Severity = severity,
                CorrelationKey = correlationKey,
                SourceIp = sourceIp,
                SourceHost = best?.ComputerName,
                SourceAgentId = best?.AgentId,
                SourcePort = best?.LocalPort ?? sample.SourcePort,
                DestinationIp = GuessLocalIp(batch) ?? sample.DestinationIp,
                DestinationHost = sample.ComputerName,
                DestinationAgentId = sample.AgentId,
                DestinationPort = sample.DestinationPort ?? best?.RemotePort,
                ProcessName = best?.ProcessName,
                ProcessId = best?.ProcessId is > 0 ? best.ProcessId : null,
                ProcessPath = best?.ProcessPath,
                ProcessCommandLine = best?.ProcessCommandLine,
                ExecutableSha256 = best?.ExecutableSha256,
                Services = services,
                ServiceAccount = null,
                Username = identity.Username,
                Domain = identity.Domain,
                LogonProcess = identity.LogonProcess,
                LogonType = identity.LogonType,
                AuthenticationPackage = identity.AuthenticationPackage,
                FailedAttempts = failed,
                DistinctUsernames = distinctUsers,
                SuccessfulLogonCount = failed == 0 ? list.Count(e => e.EventId == 4624) : matches.Count,
                PrivilegedLogon = privileged,
                FirstSeen = list.Min(e => e.TimestampUtc),
                LastSeen = list.Max(e => e.TimestampUtc),
                Description = $"{title}: {sourceIp} -> {sample.ComputerName}",
                EvidenceEvents = Evidence(50).Select(e => new EvidenceEventSummary
                {
                    EventId = e.EventId,
                    TimestampUtc = e.TimestampUtc,
                    Username = e.Username,
                    SourceIp = e.SourceIp,
                    Status = e.Status,
                    EventRecordId = e.EventRecordId
                }).ToList(),
                EvidenceJson = JsonSerializer.Serialize(new
                {
                    auth = Evidence(30),
                    source = best
                }),
                Status = "Open"
            };

            // Prefer destination port from outbound remote port when auth lacks it
            if (incident.DestinationPort is null or 0 && best is not null)
            {
                incident.DestinationPort = best.RemotePort;
            }

            incidents.Add(incident);
        }

        return Dedup(incidents);
    }

    private static bool Known(string? value) => !string.IsNullOrWhiteSpace(value) && value.Trim() != "-";

    private static (string Agent, string Host, string Source) SourceKey(SecurityEventRecord e) =>
        (e.AgentId, e.ComputerName?.Trim().ToUpperInvariant() ?? "", e.SourceIp!.Trim().ToUpperInvariant());

    // The caller groups unique events by destination agent, host and source IP first.
    private static List<SecurityEventRecord> SuccessesAfterFailures(IEnumerable<SecurityEventRecord> group)
    {
        var failures = group.Where(e => e.EventId == 4625 && Known(e.Username))
            .ToLookup(e => e.Username!.Trim(), StringComparer.OrdinalIgnoreCase);
        return group.Where(s => s.EventId == 4624 && Known(s.Username) && Known(s.ComputerName) && Known(s.AgentId) &&
                failures[s.Username!.Trim()].Where(f =>
                    f.TimestampUtc < s.TimestampUtc && s.TimestampUtc - f.TimestampUtc <= TimeSpan.FromMinutes(15) &&
                    (!Known(f.Domain) || !Known(s.Domain) ||
                     string.Equals(f.Domain!.Trim(), s.Domain!.Trim(), StringComparison.OrdinalIgnoreCase)))
                .Take(5).Count() == 5)
            .OrderBy(s => s.TimestampUtc).ToList();
    }

    private static List<Incident> BuildLocalSprayIncidents(AgentIngestBatch batch, List<SecurityEventRecord> authEvents)
    {
        if (authEvents.Count < 20)
        {
            return [];
        }

        var bySource = authEvents.GroupBy(SourceKey);
        var list = new List<Incident>();
        foreach (var g in bySource)
        {
            var events = g.Where(e => e.EventId == 4625).ToList();
            var users = events.Select(e => e.Username).Where(Known)
                .Distinct(StringComparer.OrdinalIgnoreCase).ToList();
            if (events.Count < 20 || users.Count < 5)
            {
                continue;
            }

            var sample = events[0];
            var outbound = batch.NetworkConnections
                .Where(n => string.Equals(n.LocalAddress, sample.SourceIp, StringComparison.OrdinalIgnoreCase) ||
                            string.Equals(n.RemoteAddress, GuessLocalIp(batch), StringComparison.OrdinalIgnoreCase))
                .OrderByDescending(n => n.TimestampUtc)
                .FirstOrDefault();

            // Also accept source-side connection reports in same multi-agent batch simulation
            outbound ??= batch.NetworkConnections
                .Where(n => n.IsNew && n.ProcessId > 0)
                .OrderByDescending(n => n.TimestampUtc)
                .FirstOrDefault();

            var matches = SuccessesAfterFailures(g);
            var success = matches.LastOrDefault();

            var id = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(
                $"local|{sample.AgentId}|{sample.SourceIp}|{sample.ComputerName}|{events.Count}"))).ToLowerInvariant()[..24];

            list.Add(new Incident
            {
                IncidentId = id,
                Title = "Internal Password Spray",
                RuleId = "INTERNAL_PASSWORD_SPRAY",
                Severity = Severity.High,
                SourceIp = sample.SourceIp,
                DestinationIp = GuessLocalIp(batch) ?? sample.DestinationIp ?? sample.ComputerName,
                DestinationHost = sample.ComputerName,
                DestinationAgentId = sample.AgentId,
                DestinationPort = outbound?.RemotePort ?? sample.DestinationPort ?? 0,
                ProcessName = outbound?.ProcessName,
                ProcessId = outbound?.ProcessId is > 0 ? outbound.ProcessId : null,
                ProcessPath = outbound?.ProcessPath,
                Services = SplitServices(outbound?.ServiceNames),
                ServiceAccount = "LocalSystem",
                LogonProcess = sample.LogonProcess ?? events.Select(e => e.LogonProcess).FirstOrDefault(x => !string.IsNullOrEmpty(x)),
                LogonType = sample.LogonType ?? events.Select(e => e.LogonType).FirstOrDefault(x => x.HasValue),
                FailedAttempts = events.Count,
                DistinctUsernames = users.Count,
                Username = success?.Username,
                Domain = success?.Domain,
                SuccessfulLogonCount = matches.Count,
                FirstSeen = events.Min(e => e.TimestampUtc),
                LastSeen = events.Concat(matches).Max(e => e.TimestampUtc),
                EvidenceEvents = events.Concat(matches).TakeLast(50).Select(e => new EvidenceEventSummary
                {
                    EventId = e.EventId,
                    TimestampUtc = e.TimestampUtc,
                    Username = e.Username,
                    SourceIp = e.SourceIp,
                    Status = e.Status,
                    EventRecordId = e.EventRecordId
                }).ToList(),
                Status = "Open"
            });
        }

        return list;
    }

    private static List<string> SplitServices(string? names) =>
        string.IsNullOrWhiteSpace(names)
            ? []
            : names.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).ToList();

    private static string? GuessLocalIp(AgentIngestBatch batch) =>
        batch.NetworkConnections
            .Select(n => n.LocalAddress)
            .FirstOrDefault(a => !string.IsNullOrWhiteSpace(a) && a is not "127.0.0.1" and not "0.0.0.0" and not "::1");

    private static List<Incident> Dedup(List<Incident> incidents) =>
        incidents
            .GroupBy(i => i.IncidentId)
            .Select(g => g.OrderByDescending(x => x.FailedAttempts).First())
            .ToList();
}
