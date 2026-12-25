using CherrySentinel.Agent.Linux.Collectors;
using CherrySentinel.Agent.Linux.Detection;
using CherrySentinel.Shared.Enums;
using Microsoft.Extensions.Logging.Abstractions;
using Xunit;

namespace CherrySentinel.Detection.Tests;

public class LinuxLogAnalyzerTests
{
    private static LinuxLogAnalyzer.AnalysisResult? Analyze(string channel, string text, string log = "access.log") =>
        LinuxLogAnalyzer.Analyze(new LogLine
        {
            Channel = channel,
            Path = channel == "auth" ? "/var/log/auth.log" : $"/var/log/{channel}/{log}",
            TimestampUtc = DateTimeOffset.UtcNow,
            Line = text
        }, "test-agent", "test-host");

    private static string Access(string target, int status = 200) =>
        $"192.0.2.4 - - [25/Dec/2026:12:00:00 +0000] \"GET {target} HTTP/1.1\" {status} 42";

    [Theory]
    [InlineData("nginx", "/index.php?page=%252e%252e%252fsecret", "LNX_PATH_TRAV", 9006)]
    [InlineData("apache", "/%2E%2E%5Cprivate", "LNX_PATH_TRAV", 9006)]
    [InlineData("nginx", "/search?q=UNION+ALL%20SELECT+1", "LNX_SQLi", 9005)]
    [InlineData("apache", "/index.php?id=0%20OR%201%3D1", "LNX_SQLi", 9005)]
    [InlineData("nginx", "/app/%2eenv.production", "LNX_SENSITIVE_FILE_PROBE", 9007)]
    [InlineData("apache", "/.git/config?source=test", "LNX_SENSITIVE_FILE_PROBE", 9007)]
    [InlineData("nginx", "/uploads/shell.php", "LNX_WEB_SHELL_PROBE", 9004)]
    public void RequestSignalsTakePriorityOver5xxAndNeverRestartServices(
        string channel, string target, string ruleId, int eventId)
    {
        var result = Analyze(channel, Access(target, 500));
        Assert.NotNull(result);
        Assert.Equal(ruleId, result.Alert?.RuleId);
        Assert.Equal(eventId, result.Event.EventId);
        Assert.Equal("192.0.2.4", result.Alert?.SourceIp);
        Assert.True(result.Alert?.LogOnly);
        Assert.Null(result.SuggestedActionType);
        Assert.Null(result.SuggestedService);
    }

    [Theory]
    [InlineData("/wp-admin/admin-ajax.php?action=heartbeat")]
    [InlineData("/index.php?page=2")]
    [InlineData("/default.aspx")]
    [InlineData("/shellfish")]
    [InlineData("/.env.example")]
    [InlineData("/products?name=alert")]
    [InlineData("/bad%2encoding%ZZ")]
    public void NormalRequestsAndUntrustedHeaderTextDoNotRaiseAlerts(string target)
    {
        var entry = Access(target) + " \"https://example.test/shell.php\" \"Connection refused /etc/passwd\"";
        Assert.Null(Analyze("nginx", entry));
    }

    [Fact]
    public void ServerErrorsStillAlertWithoutTreatingQueryIpsAsClients()
    {
        var result = Analyze("apache", Access("/index.php?ip=198.51.100.2", 503).Replace("192.0.2.4", "localhost"));
        Assert.NotNull(result);
        Assert.Equal("LNX_HTTP_5XX", result.Alert?.RuleId);
        Assert.Null(result.Event.SourceIp);
        Assert.Null(result.SuggestedActionType);
    }

    [Fact]
    public void AccessLogEvidenceKeepsOnlyClientAndStatus()
    {
        var text = Access("/private-path/.env?token=query-secret", 403).Replace("192.0.2.4", "2001:db8::1")
            + " \"https://example.test/referrer-secret\" \"agent-secret\"";
        var result = Analyze("nginx", text);
        Assert.NotNull(result?.Alert);
        Assert.Equal("2001:db8::1", result.Event.SourceIp);
        Assert.Equal("HTTP client=2001:db8::1 status=403", result.Event.RawXml);
        Assert.Equal(result.Event.RawXml, result.Alert.Description);
        Assert.Contains("status=403", result.Alert.EvidenceJson);
        Assert.DoesNotContain("secret", result.Alert.EvidenceJson);
        Assert.DoesNotContain("private-path", result.Alert.EvidenceJson);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(50000)]
    public void RequestAfterPollLimit_IsAnalyzedExactlyOnce(int padding)
    {
        var path = Path.Combine(Path.GetTempPath(), $"nginx-access-{Guid.NewGuid():N}.log");
        try
        {
            File.WriteAllText(path, Access("/ปกติ") + new string('x', padding) + "\r\n" + Access("/home") + "\n" + Access("/.env") + "\n");
            var tailer = new LogFileTailer(NullLogger.Instance);
            Assert.Equal(2, tailer.ReadNewLines([path], 2).Count);
            var next = Assert.Single(tailer.ReadNewLines([path], 2));
            var result = LinuxLogAnalyzer.Analyze(next, "a", "host");
            Assert.Equal("LNX_SENSITIVE_FILE_PROBE", result?.Alert?.RuleId);
            Assert.Empty(tailer.ReadNewLines([path], 2));
        }
        finally
        {
            File.Delete(path);
        }
    }

    [Fact]
    public void TruncatedAccessLogCannotSuggestARestart()
    {
        Assert.Null(Analyze("nginx", "192.0.2.4 - - [date] \"GET /alert"));
    }

    [Fact]
    public void NginxErrorLogsSeparateRequestProbesFromRealServiceFailures()
    {
        var probe = Analyze("nginx", "[error] missing file, client: 192.0.2.5, request: \"GET /.env HTTP/2.0\"", "error.log");
        Assert.Equal("LNX_SENSITIVE_FILE_PROBE", probe?.Alert?.RuleId);
        Assert.Equal("HTTP client=192.0.2.5 status=-", probe?.Event.RawXml);
        Assert.Null(probe?.SuggestedActionType);

        var error = Analyze("nginx", "[error] upstream timed out, client: 192.0.2.5, request: \"GET /home HTTP/1.1\"", "error.log");
        Assert.Equal("LNX_NGINX_UPSTREAM", error?.Alert?.RuleId);
        Assert.Equal("RestartService", error?.SuggestedActionType);
    }

    [Theory]
    [InlineData("sshd[12]: Failed password for invalid user joe from 192.0.2.6", "LNX_SSH_INVALID", Severity.Medium)]
    [InlineData("sshd[12]: Failed password for joe from 192.0.2.6", "LNX_SSH_FAIL", Severity.Medium)]
    [InlineData("sudo[34]: pam_unix(sudo:auth): authentication failure", "LNX_SUDO_FAIL", Severity.High)]
    [InlineData("sudo: joe : 1 incorrect password attempt", "LNX_SUDO_FAIL", Severity.High)]
    public void SpecificAuthenticationSignalsWinOverGenericFailure(string text, string ruleId, Severity severity)
    {
        var result = Analyze("auth", text);
        Assert.NotNull(result?.Alert);
        Assert.Equal(ruleId, result.Alert.RuleId);
        Assert.Equal(severity, result.Alert.Severity);
    }
}
