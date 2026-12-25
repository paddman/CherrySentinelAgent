using CherrySentinel.Server.Correlation;
using CherrySentinel.Server.Data;
using CherrySentinel.Shared.Contracts;
using CherrySentinel.Shared.Enums;
using CherrySentinel.Shared.Models;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Xunit;

namespace CherrySentinel.Integration.Tests;

/// <summary>
/// Verifies multi-host threat tracking (A→B→C). Detection only — no offensive behavior.
/// </summary>
public class LateralMovementTrackerTests
{
    private static LateralMovementTracker CreateTracker() =>
        new(
            Options.Create(new CorrelationOptions { TimestampToleranceSeconds = 120 }),
            NullLogger<LateralMovementTracker>.Instance,
            new NullCentralStore());

    [Fact]
    public void Tracks_Threat_From_Source_To_Multiple_Hosts()
    {
        var tracker = CreateTracker();

        var now = DateTimeOffset.UtcNow;
        var hop1 = new Incident
        {
            IncidentId = "inc1",
            Title = "Internal Password Spray",
            RuleId = "INTERNAL_PASSWORD_SPRAY",
            Severity = Severity.High,
            SourceIp = "10.0.105.35",
            SourceHost = "SRC-35",
            DestinationIp = "10.0.105.190",
            DestinationHost = "DEST-190",
            DestinationPort = 80,
            ProcessId = 1684,
            ProcessName = "svchost.exe",
            Services = ["IPTVManagementService"],
            FailedAttempts = 80,
            DistinctUsernames = 11,
            SuccessfulLoginDetected = false,
            FirstSeen = now.AddMinutes(-10),
            LastSeen = now.AddMinutes(-8)
        };

        var hop2 = new Incident
        {
            IncidentId = "inc2",
            Title = "Network Logon Burst",
            RuleId = "NETWORK_LOGON_BURST",
            Severity = Severity.Medium,
            SourceIp = "10.0.105.190",
            SourceHost = "DEST-190",
            DestinationIp = "10.0.105.200",
            DestinationHost = "DEST-200",
            DestinationPort = 445,
            Username = "admin",
            FailedAttempts = 0,
            SuccessfulLoginDetected = true,
            FirstSeen = now.AddMinutes(-5),
            LastSeen = now.AddMinutes(-4)
        };

        var campaigns = tracker.IngestIncidents([hop1, hop2]);
        Assert.NotEmpty(campaigns);

        var multi = tracker.ListCampaigns().FirstOrDefault(c => c.Hops.Count >= 2)
                    ?? campaigns.OrderByDescending(c => c.Hops.Count).First();

        Assert.True(multi.Hops.Count >= 2 || multi.InvolvedIps.Count >= 2);

        var byHost = tracker.FindByHostOrIp("10.0.105.200");
        Assert.NotEmpty(byHost);

        var display = multi.FormatDisplay();
        Assert.Contains("Threat Campaign", display);
        Assert.Contains("Lateral path", display);

        var catalog = tracker.GetThreatCatalog();
        Assert.Contains(catalog, e => e.DetectionRuleId == "INTERNAL_PASSWORD_SPRAY");
        Assert.Contains(catalog, e => e.Category == "lateral_movement");
        Assert.Contains(catalog, e => e.Category == "persistence");
    }

    [Fact]
    public void FindByHost_Returns_Empty_For_Unknown()
    {
        var tracker = CreateTracker();
        Assert.Empty(tracker.FindByHostOrIp("203.0.113.1"));
    }

    private static Task<IReadOnlyList<Incident>> Correlate(AgentIngestBatch batch) =>
        new CrossHostCorrelator(new NullCentralStore(), Options.Create(new CorrelationOptions()),
            NullLogger<CrossHostCorrelator>.Instance).CorrelateAsync(batch, CancellationToken.None);

    [Theory]
    [InlineData("match")]
    [InlineData("early")]
    [InlineData("expired")]
    [InlineData("other-user")]
    [InlineData("other-domain")]
    [InlineData("other-host")]
    [InlineData("other-agent")]
    [InlineData("other-source")]
    [InlineData("duplicate")]
    public async Task SpraySuccess_Requires_Five_Unique_Prior_Failures_For_The_Same_Identity(string scenario)
    {
        var now = DateTimeOffset.UtcNow;
        SecurityEventRecord Login(int id, long record, string user) => new()
        {
            EventId = id, EventRecordId = record, TimestampUtc = now.AddSeconds(-record),
            ComputerName = "server", AgentId = "agent", SourceIp = "192.0.2.1", Username = user, Domain = "LAB"
        };
        var success = Login(4624, 1, "Alice");
        var events = Enumerable.Range(2, 20).Select(i => Login(4625, i, $"user{i % 5}")).ToList();
        events.Insert(0, success); // Batch order need not match event time.
        events.AddRange(Enumerable.Range(22, 5).Select(i => Login(4625, i, "alice")));
        events.Add(Login(4625, 27, "other")); // Earliest event belongs to someone else.
        switch (scenario)
        {
            case "early": success.TimestampUtc = now.AddMinutes(-1); break;
            case "expired": events[^2].TimestampUtc = now.AddMinutes(-16); break;
            case "other-user": success.Username = "bob"; break;
            case "other-domain": success.Domain = "OTHER"; break;
            case "other-host": success.ComputerName = "server2"; break;
            case "other-agent": success.AgentId = "agent2"; break;
            case "other-source": success.SourceIp = "192.0.2.2"; break;
            case "duplicate": events[^2] = events[^3]; break;
        }

        var incidents = await Correlate(new AgentIngestBatch { SecurityEvents = events });
        Assert.Equal(2, incidents.Count); // Local and cross-host views.
        Assert.All(incidents, i =>
        {
            Assert.Equal(scenario == "match", i.SuccessfulLoginDetected);
            Assert.Equal(scenario == "duplicate" ? 25 : 26, i.FailedAttempts);
            if (scenario == "match") Assert.Equal("Alice", i.Username);
        });
        Assert.Equal(scenario == "match", incidents.Any(i => i.RuleId == "SPRAY_THEN_SUCCESS"));
    }

    [Fact]
    public async Task SuccessfulLogon_With_Network_Context_Only_Remains_Authentication_Activity()
    {
        var incidents = await Correlate(new AgentIngestBatch
        {
            SecurityEvents = [new() { EventId = 4624, SourceIp = "192.0.2.1", Username = "alice",
                TimestampUtc = DateTimeOffset.UtcNow, ComputerName = "server", AgentId = "agent" }],
            NetworkConnections = [new() { LocalAddress = "192.0.2.1", IsNew = true }]
        });
        var incident = Assert.Single(incidents);
        Assert.Equal("AUTH_ACTIVITY", incident.RuleId);
        Assert.True(incident.SuccessfulLoginDetected);
        Assert.DoesNotContain("Spray", incident.Title);
    }

    private sealed class NullCentralStore : ICentralStore
    {
        public Task InitializeAsync() => Task.CompletedTask;
        public Task RegisterAgentAsync(AgentRegistrationRequest req) => Task.CompletedTask;
        public Task UpsertAgentAsync(AgentHeartbeat hb) => Task.CompletedTask;
        public Task<bool> HasIdempotencyKeyAsync(string key) => Task.FromResult(false);
        public Task SaveIdempotencyKeyAsync(string key) => Task.CompletedTask;
        public Task SaveBatchAsync(AgentIngestBatch batch) => Task.CompletedTask;
        public Task UpsertIncidentAsync(Incident incident) => Task.CompletedTask;
        public Task<IReadOnlyList<Incident>> ListIncidentsAsync(int take) => Task.FromResult<IReadOnlyList<Incident>>(Array.Empty<Incident>());
        public Task<Incident?> GetIncidentAsync(string id) => Task.FromResult<Incident?>(null);
        public Task<IReadOnlyList<object>> ListAgentsAsync() => Task.FromResult<IReadOnlyList<object>>(Array.Empty<object>());
        public Task<IReadOnlyList<NetworkConnectionRecord>> FindOutboundAsync(string remoteIp, int? remotePort, DateTimeOffset from, DateTimeOffset to) =>
            Task.FromResult<IReadOnlyList<NetworkConnectionRecord>>(Array.Empty<NetworkConnectionRecord>());
        public Task SavePendingActionAsync(ResponseActionRequest request, string agentKey) => Task.CompletedTask;
        public Task<List<ResponseActionRequest>> TakePendingActionsAsync(string agentId) => Task.FromResult(new List<ResponseActionRequest>());
        public Task<ResponseActionRequest?> GetPendingActionAsync(string requestId) => Task.FromResult<ResponseActionRequest?>(null);
        public Task UpsertCampaignJsonAsync(string campaignId, string json) => Task.CompletedTask;
        public Task<IReadOnlyList<(string Id, string Json)>> ListCampaignJsonAsync(int take) =>
            Task.FromResult<IReadOnlyList<(string, string)>>(Array.Empty<(string, string)>());
        public Task AppendAuditAsync(string actor, string action, string? target, string result, string? detailJson, string? sourceIp) => Task.CompletedTask;
        public Task<IReadOnlyList<AuditLogEntry>> ListAuditAsync(int take) => Task.FromResult<IReadOnlyList<AuditLogEntry>>(Array.Empty<AuditLogEntry>());
        public Task<AgentPolicy> GetActivePolicyAsync(string? agentId = null) => Task.FromResult(new AgentPolicy());
        public Task UpsertPolicyAsync(AgentPolicy policy) => Task.CompletedTask;
        public Task<string?> IssueAgentApiKeyAsync(string agentId, bool rotate) => Task.FromResult<string?>(null);
        public Task SetAgentApiKeyHashAsync(string agentId, string keyHash) => Task.CompletedTask;
        public Task<string?> FindAgentIdByApiKeyHashAsync(string keyHash) => Task.FromResult<string?>(null);
        public Task UpdateAgentIntegrityAsync(string agentId, string? binarySha256, bool? isSigned, int? policyVersion) => Task.CompletedTask;
        public Task SaveAgentMetricsAsync(AgentHeartbeat hb) => Task.CompletedTask;
        public Task<IReadOnlyList<AgentMetricsSample>> ListAgentMetricsAsync(string agentId, int take = 60) =>
            Task.FromResult<IReadOnlyList<AgentMetricsSample>>(Array.Empty<AgentMetricsSample>());
        public Task<AgentInventoryItem?> GetAgentAsync(string agentId, int metricsTake = 60) => Task.FromResult<AgentInventoryItem?>(null);
    }
}
