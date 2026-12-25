using System.Text.Json;
using CherrySentinel.Core.Configuration;
using CherrySentinel.Core.Security;
using CherrySentinel.Shared.Models;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Xunit;

namespace CherrySentinel.Detection.Tests;

public class CorrelationWindowTests
{
    private readonly DateTimeOffset _now = DateTimeOffset.UtcNow;

    private static async Task<RuleEngine> EngineAsync()
    {
        var path = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "../../../../../config/rules.json"));
        var engine = new RuleEngine(
            Options.Create(new DetectionOptions { RulesPath = path }),
            Options.Create(new AgentOptions { AgentId = "a", ComputerName = "srv" }),
            NullLogger<RuleEngine>.Instance);
        await engine.InitializeAsync(default);
        return engine;
    }

    private SecurityEventRecord Event(int id, int record, int secondsAgo, string? session = null) => new()
    {
        AgentId = "a", ComputerName = "srv", Channel = "Security", EventId = id,
        EventRecordId = record, TimestampUtc = _now.AddSeconds(-secondsAgo),
        SourceIp = id == 4672 ? null : "192.0.2.1", Username = "operator", Domain = "LAB",
        RawXml = session is null ? "" : $"""
            <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
              <EventData><Data Name="{(id == 4672 ? "Subject" : "Target")}LogonId">{session}</Data></EventData>
            </Event>
            """
    };

    [Fact]
    public async Task OverlappingSnapshots_CountEachFailureOnce_AndKeepEarlierEvidence()
    {
        var engine = await EngineAsync();
        var failures = Enumerable.Range(1, 20).Select(i => Event(4625, i, 60 - i)).ToArray();
        var first = await engine.EvaluateAsync([.. failures[..19], failures[0]], [], default);
        Assert.DoesNotContain(first, a => a.RuleId == "BRUTE_FORCE_SINGLE_ACCOUNT");
        var second = await engine.EvaluateAsync([.. failures, failures[19]], [], default);
        Assert.Equal(20, Assert.Single(second, a => a.RuleId == "BRUTE_FORCE_SINGLE_ACCOUNT").EventCount);
    }

    [Fact]
    public async Task PresenceWithZeroCooldown_RequiresFreshMatchingEvidence()
    {
        var engine = await EngineAsync();
        var cleared = Event(1102, 1, 40);
        var first = await engine.EvaluateAsync([cleared, cleared], [], default);
        Assert.Equal(1, Assert.Single(first, a => a.RuleId == "SECURITY_LOG_CLEARED").EventCount);
        var replay = await engine.EvaluateAsync([cleared, Event(4625, 2, 30)], [], default);
        Assert.DoesNotContain(replay, a => a.RuleId == "SECURITY_LOG_CLEARED");
        var next = await engine.EvaluateAsync([cleared, Event(1102, 1, 10)], [], default);
        Assert.Equal(1, Assert.Single(next, a => a.RuleId == "SECURITY_LOG_CLEARED").EventCount);
    }

    [Fact]
    public async Task SeparatePolls_KeepFailuresSuccessAndOnlyTheMatchingPrivilege()
    {
        var engine = await EngineAsync();
        Assert.True(engine.EventWindowMinutes >= 15);
        var events = Enumerable.Range(1, 30).Select(i => Event(4625, i, 750 - i)).ToList();
        await engine.EvaluateAsync(events, [], default);
        events.Insert(0, Event(4624, 31, 25, "0xa4"));
        events.Insert(0, Event(4672, 32, 24, "0xbe"));
        var logon = await engine.EvaluateAsync(events, [], default);
        Assert.Contains(logon, a => a.RuleId == "SPRAY_THEN_SUCCESS" && a.EventCount == 31);
        Assert.DoesNotContain(logon, a => a.RuleId == "PRIVILEGED_LOGON_AFTER_FAILURES");

        events.Insert(0, Event(4672, 33, 23, "0xA4"));
        var alerts = await engine.EvaluateAsync(events, [], default);
        var match = Assert.Single(alerts, a => a.RuleId == "PRIVILEGED_LOGON_AFTER_FAILURES");
        Assert.Equal(32, match.EventCount);
        using var evidence = JsonDocument.Parse(match.EvidenceJson);
        var ids = evidence.RootElement.EnumerateArray().Select(e => e.GetProperty("eventRecordId").GetInt64()).ToArray();
        Assert.Equal(25, ids.Length);
        Assert.Equal(new long[] { 31, 33 }, ids[^2..]);
        Assert.DoesNotContain(32L, ids);
    }

    [Theory]
    [InlineData("earlier success")]
    [InlineData("other agent")]
    [InlineData("other host")]
    [InlineData("other user")]
    [InlineData("other domain")]
    [InlineData("other source")]
    [InlineData("missing source")]
    [InlineData("missing user")]
    [InlineData("expired")]
    public async Task UnrelatedLogons_AreNotSequences(string scenario)
    {
        var engine = await EngineAsync();
        var failures = Enumerable.Range(1, 5).Select(i => Event(4625, i, 60 - i)).ToList();
        var success = Event(4624, 6, 20);
        switch (scenario)
        {
            case "earlier success": success.TimestampUtc = _now.AddMinutes(-2); break;
            case "other agent": success.AgentId = "b"; break;
            case "other host": success.ComputerName = "srv2"; break;
            case "other user": success.Username = "admin"; break;
            case "other domain": success.Domain = "CORP"; break;
            case "other source": success.SourceIp = "192.0.2.2"; break;
            case "missing source": failures.ForEach(e => e.SourceIp = null); success.SourceIp = null; break;
            case "missing user": failures.ForEach(e => e.Username = "-"); success.Username = "-"; break;
            case "expired": failures.ForEach(e => e.TimestampUtc = _now.AddMinutes(-16)); break;
        }

        var alerts = await engine.EvaluateAsync([.. failures, success, Event(4672, 7, 19)], [], default);
        Assert.DoesNotContain(alerts, a => a.RuleId is "SPRAY_THEN_SUCCESS" or "PRIVILEGED_LOGON_AFTER_FAILURES");
    }

    [Theory]
    [InlineData("admin", "srv", "LAB", 19, null, false)]
    [InlineData("operator", "srv2", "LAB", 19, null, false)]
    [InlineData("operator", "srv", "OTHER", 19, null, false)]
    [InlineData("operator", "srv", "LAB", 19, "0x11", false)]
    [InlineData("operator", "srv", "LAB", 21, null, false)]
    [InlineData("OPERATOR", "SRV", "lab", 19, null, true)]
    public async Task PrivilegeWithoutKnownSession_RequiresMatchingIdentityAndOrder(
        string user, string host, string domain, int secondsAgo, string? session, bool expected)
    {
        var engine = await EngineAsync();
        var privilege = Event(4672, 5, secondsAgo, session);
        privilege.Username = user;
        privilege.ComputerName = host;
        privilege.Domain = domain;
        var alerts = await engine.EvaluateAsync(
            [Event(4625, 1, 60), Event(4625, 2, 50), Event(4625, 3, 40), Event(4624, 4, 20), privilege],
            [], default);
        Assert.Equal(expected, alerts.Any(a => a.RuleId == "PRIVILEGED_LOGON_AFTER_FAILURES"));
    }

    [Fact]
    public void LogClearActor_UsesUserDataNamespace_AndMalformedXmlIsSafe()
    {
        var fields = WindowsEventData.Parse("""
            <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><UserData>
              <LogFileCleared xmlns="http://manifests.microsoft.com/win/2004/08/windows/eventlog">
                <SubjectUserName>operator</SubjectUserName>
              </LogFileCleared>
            </UserData></Event>
            """);
        Assert.Equal("operator", fields["SubjectUserName"]);
        Assert.Empty(WindowsEventData.Parse("<Event><EventData>"));
    }
}
