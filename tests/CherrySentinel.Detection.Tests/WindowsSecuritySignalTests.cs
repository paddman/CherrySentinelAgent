using System.Text.Json;
using CherrySentinel.Core.Configuration;
using CherrySentinel.Shared.Enums;
using CherrySentinel.Shared.Models;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Xunit;

namespace CherrySentinel.Detection.Tests;

public class WindowsSecuritySignalTests
{
    private const string Defender = "Microsoft-Windows-Windows Defender/Operational";

    [Theory]
    [InlineData("Security", 1102, "SECURITY_LOG_CLEARED", Severity.Critical)]
    [InlineData("Security", 4719, "AUDIT_POLICY_CHANGED", Severity.Medium)]
    [InlineData("Security", 4702, "SCHEDULED_TASK_UPDATED", Severity.Medium)]
    [InlineData(Defender, 1116, "DEFENDER_THREAT_DETECTED", Severity.High)]
    [InlineData(Defender, 5001, "DEFENDER_REALTIME_DISABLED", Severity.High)]
    [InlineData(Defender, 5013, "DEFENDER_TAMPER_BLOCKED", Severity.High)]
    public async Task BothRuleSets_RequireSubscribedChannel_AndEmitLogOnlyEvidence(
        string channel, int eventId, string ruleId, Severity severity)
    {
        Assert.Contains(new EventLogCollectorOptions().Channels,
            watch => watch.LogName == channel && watch.EventIds.Contains(eventId));

        foreach (var file in new[] { "config/rules.json", "rules/default-rules.json" })
        {
            var path = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "../../../../..", file));
            Assert.True(File.Exists(path), path);
            var engine = new RuleEngine(
                Options.Create(new DetectionOptions { RulesPath = path }),
                Options.Create(new AgentOptions { AgentId = "test", ComputerName = "host" }),
                NullLogger<RuleEngine>.Instance);
            await engine.InitializeAsync(CancellationToken.None);

            var timestamp = DateTimeOffset.UtcNow.AddSeconds(-1);
            SecurityEventRecord Record(string log) => new()
            {
                AgentId = "test", ComputerName = "host", EventId = eventId, Channel = log,
                TimestampUtc = timestamp, EventRecordId = 17, RawXml = "<Event>private-marker</Event>",
                TaskName = eventId == 4702 ? @"\Maintenance" : null
            };

            // Record IDs are local to a channel. The unrelated event must not mask the real one.
            var unrelated = await engine.EvaluateAsync([Record("Application")], [], CancellationToken.None);
            Assert.DoesNotContain(unrelated, a => a.RuleId == ruleId);
            var alerts = await engine.EvaluateAsync([Record(channel)], [], CancellationToken.None);
            var alert = Assert.Single(alerts, a => a.RuleId == ruleId);
            Assert.True(alert.LogOnly);
            Assert.Equal(severity, alert.Severity);
            Assert.DoesNotContain("private-marker", alert.EvidenceJson);
            using var evidence = JsonDocument.Parse(alert.EvidenceJson);
            var item = evidence.RootElement[0];
            Assert.Equal(channel, item.GetProperty("channel").GetString());
            Assert.Equal(17, item.GetProperty("eventRecordId").GetInt64());
            if (eventId == 4702)
                Assert.Equal(@"\Maintenance", item.GetProperty("taskName").GetString());
        }
    }
}
