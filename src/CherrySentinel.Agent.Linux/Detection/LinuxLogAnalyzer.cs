using System.Net;
using System.Text.RegularExpressions;
using CherrySentinel.Agent.Linux.Collectors;
using CherrySentinel.Shared.Enums;
using CherrySentinel.Shared.Models;

namespace CherrySentinel.Agent.Linux.Detection;

/// <summary>
/// Pattern-based analysis for nginx / PHP / Docker / Node / auth / generic Linux logs.
/// Produces SecurityEventRecord + optional DetectionAlert for Central ingest.
/// </summary>
internal static partial class LinuxLogAnalyzer
{
    private static readonly (Regex Rx, string RuleId, string Title, Severity Sev, int EventId, bool SuggestRemediate)[] Rules =
    [
        // nginx / reverse proxy
        (NginxCritical(), "LNX_NGINX_CRIT", "Nginx critical/error", Severity.High, 9001, true),
        (NginxUpstream(), "LNX_NGINX_UPSTREAM", "Nginx upstream failure", Severity.High, 9002, true),

        // PHP
        (PhpFatal(), "LNX_PHP_FATAL", "PHP fatal / parse error", Severity.High, 9101, true),
        (PhpWarn(), "LNX_PHP_WARN", "PHP warning / notice flood signal", Severity.Low, 9102, false),

        // Docker
        (DockerOom(), "LNX_DOCKER_OOM", "Docker container OOM killed", Severity.Critical, 9201, true),
        (DockerExit(), "LNX_DOCKER_EXIT", "Docker container exited unexpectedly", Severity.High, 9202, true),
        (DockerError(), "LNX_DOCKER_ERR", "Docker daemon/container error", Severity.Medium, 9203, false),

        // Node.js
        (NodeCrash(), "LNX_NODE_CRASH", "Node.js crash / uncaught exception", Severity.High, 9301, true),
        (NodeOom(), "LNX_NODE_OOM", "Node.js out of memory", Severity.Critical, 9302, true),

        // Auth / SSH
        (SudoFail(), "LNX_SUDO_FAIL", "sudo authentication failure", Severity.High, 9403, false),
        (SshInvalidUser(), "LNX_SSH_INVALID", "SSH invalid user", Severity.Medium, 9402, false),
        (SshFail(), "LNX_SSH_FAIL", "SSH authentication failure", Severity.Medium, 9401, false),
        (RootLogin(), "LNX_ROOT_LOGIN", "Root login activity", Severity.High, 9404, false),

        // Disk / system
        (DiskFull(), "LNX_DISK_FULL", "No space left on device", Severity.Critical, 9501, true),
        (Segfault(), "LNX_SEGFAULT", "Process segfault", Severity.High, 9502, false),
        (KernelOom(), "LNX_KERNEL_OOM", "Kernel OOM killer", Severity.Critical, 9503, true),
    ];

    public sealed record AnalysisResult(
        SecurityEventRecord Event,
        DetectionAlert? Alert,
        string? SuggestedActionType,
        string? SuggestedService);

    public static AnalysisResult? Analyze(LogLine line, string agentId, string computerName)
    {
        // Access-log fields are client controlled. Only inspect the request target for
        // probes, and never feed a user agent or referrer into service remediation.
        var message = line.Line;
        var request = AccessRequest().Match(message);
        var isAccess = request.Success;
        if (!isAccess && line.Channel is "nginx" or "apache")
        {
            // A malformed or truncated access line is still untrusted.
            if (Path.GetFileName(line.Path).Contains("access", StringComparison.OrdinalIgnoreCase))
                return null;
            if (line.Channel == "nginx")
                request = NginxErrorRequest().Match(message);
        }

        if (request.Success)
        {
            // For nginx errors retain the server message before the request field.
            message = isAccess ? request.Groups["prefix"].Value : message[..request.Index];
            var target = request.Groups["target"].Value;
            // Bound decoding even for malformed or deeply nested encodings.
            for (var pass = 0; pass < 2 && target.Contains('%'); pass++)
                target = Uri.UnescapeDataString(target);
            target = target.Replace('+', ' ').Replace('\\', '/');

            if (PathTraversal().IsMatch(target))
                return Result("LNX_PATH_TRAV", "Path traversal probe", Severity.High, 9006);
            if (SensitiveFile().IsMatch(target))
                return Result("LNX_SENSITIVE_FILE_PROBE", "Sensitive file probe", Severity.High, 9007);
            if (SqlInjection().IsMatch(target))
                return Result("LNX_SQLi", "SQL injection pattern in request", Severity.High, 9005);
            if (WebShellProbe().IsMatch(target))
                return Result("LNX_WEB_SHELL_PROBE", "Web shell / RCE probe in URL", Severity.Critical, 9004);
            if (isAccess)
                return request.Groups["status"].Value[0] == '5'
                    ? Result("LNX_HTTP_5XX", "HTTP 5xx in access log", Severity.Medium, 9003)
                    : null;
        }

        foreach (var (rx, ruleId, title, sev, eventId, remediate) in Rules)
        {
            if (rx.IsMatch(message))
                return Result(ruleId, title, sev, eventId, remediate);
        }

        return IsInterestingGeneric(message)
            ? Result("LNX_LOG_INTEREST", "Interesting log line", Severity.Informational, 9999)
            : null;

        AnalysisResult Result(string ruleId, string title, Severity sev, int eventId, bool remediate = false)
        {
            var sourceIp = request.Success ? RequestClient(message, isAccess) : TryExtractIp(message);
            // Keep request targets, credentials, referrers and user agents off the wire.
            var context = request.Success
                ? $"HTTP client={sourceIp ?? "-"} status={(isAccess ? request.Groups["status"].Value : "-")}"
                : line.Line;
            var ev = new SecurityEventRecord
            {
                TimestampUtc = line.TimestampUtc,
                CollectedAtUtc = DateTimeOffset.UtcNow,
                ComputerName = computerName,
                AgentId = agentId,
                EventId = eventId,
                Channel = line.Channel,
                ProviderName = "CherrySentinel.Linux.Log",
                Status = ruleId,
                SubStatus = title,
                ProcessPath = line.Path,
                RawXml = sev == Severity.Informational ? Truncate(context, 2000) : context,
                SourceIp = sourceIp
            };

            DetectionAlert? alert = null;
            if (sev >= Severity.Medium)
            {
                alert = new DetectionAlert
                {
                    TimestampUtc = line.TimestampUtc,
                    ComputerName = computerName,
                    AgentId = agentId,
                    RuleId = ruleId,
                    RuleName = title,
                    Severity = sev,
                    Title = $"[{line.Channel}] {title}",
                    Description = Truncate(context, 500),
                    LogOnly = request.Success && !remediate,
                    SourceIp = ev.SourceIp,
                    EventCount = 1,
                    EvidenceJson = System.Text.Json.JsonSerializer.Serialize(new
                    {
                        path = line.Path,
                        channel = line.Channel,
                        line = Truncate(context, 1000)
                    })
                };
            }

            string? action = null;
            string? service = null;
            if (remediate)
            {
                (action, service) = SuggestRemediation(line.Channel, ruleId, line.Line);
            }

            return new AnalysisResult(ev, alert, action, service);
        }
    }

    private static string? RequestClient(string prefix, bool isAccess)
    {
        var address = prefix.AsSpan();
        if (!isAccess)
        {
            const string marker = "client: ";
            var start = address.LastIndexOf(marker, StringComparison.Ordinal);
            if (start < 0) return null;
            address = address[(start + marker.Length)..];
        }

        var end = address.IndexOfAny(' ', ',');
        if (end >= 0) address = address[..end];
        if (!IPAddress.TryParse(address, out var ip) || IPAddress.IsLoopback(ip) ||
            ip.Equals(IPAddress.Any) || ip.Equals(IPAddress.IPv6Any))
            return null;
        return ip.ToString();
    }

    private static (string? Action, string? Service) SuggestRemediation(string channel, string ruleId, string line)
    {
        return (channel, ruleId) switch
        {
            ("nginx", _) => ("RestartService", "nginx"),
            ("apache", _) => ("RestartService", "apache2"),
            ("php", _) => ("RestartService", DetectPhpFpmService()),
            ("docker", "LNX_DOCKER_OOM") => ("RestartDockerContainer", TryDockerName(line)),
            ("docker", "LNX_DOCKER_EXIT") => ("RestartDockerContainer", TryDockerName(line)),
            ("nodejs", _) => ("RestartService", "pm2"),
            (_, "LNX_DISK_FULL") => ("VacuumJournal", null),
            (_, "LNX_KERNEL_OOM") => ("LogOnly", null),
            _ => (null, null)
        };
    }

    private static string DetectPhpFpmService()
    {
        // Common package names; response executor tries candidates
        return "php-fpm";
    }

    private static string? TryDockerName(string line)
    {
        var m = DockerName().Match(line);
        return m.Success ? m.Groups[1].Value : null;
    }

    private static string? TryExtractIp(string line)
    {
        var m = Ipv4().Match(line);
        if (!m.Success) return null;
        var ip = m.Value;
        if (ip.StartsWith("127.") || ip == "0.0.0.0") return null;
        return ip;
    }

    private static bool IsInterestingGeneric(string line)
    {
        if (line.Length < 12) return false;
        return line.Contains("error", StringComparison.OrdinalIgnoreCase) ||
               line.Contains("critical", StringComparison.OrdinalIgnoreCase) ||
               line.Contains("fatal", StringComparison.OrdinalIgnoreCase) ||
               line.Contains("panic", StringComparison.OrdinalIgnoreCase) ||
               line.Contains("denied", StringComparison.OrdinalIgnoreCase) ||
               line.Contains("refused", StringComparison.OrdinalIgnoreCase);
    }

    private static string Truncate(string s, int max) =>
        s.Length <= max ? s : s[..max] + "…";

    [GeneratedRegex(@"(?i)\b(emerg|alert|crit|\[error\]|\[crit\]|\[emerg\])\b", RegexOptions.Compiled)]
    private static partial Regex NginxCritical();

    [GeneratedRegex(@"(?i)(upstream timed out|no live upstreams|connect\(\) failed|Connection refused)", RegexOptions.Compiled)]
    private static partial Regex NginxUpstream();

    // Common / combined access logs. The first quoted field is the request.
    [GeneratedRegex(@"^(?<prefix>[^""]*)""(?:[A-Z]+ (?<target>[^""\s]+)(?: HTTP/[\d.]+)?|-)""\s+(?<status>[0-9]{3})(?:\s|$)")]
    private static partial Regex AccessRequest();

    [GeneratedRegex(@", request: ""[A-Z]+ (?<target>[^""\s]+)(?: HTTP/[\d.]+)?""")]
    private static partial Regex NginxErrorRequest();

    [GeneratedRegex(@"(?i)(?:/(?:shell|webshell|wso|c99|r57)\.(?:php\d?|aspx?|jsp)(?:[?;/]|$)|[?&](?:cmd|exec|shell)=(?:whoami|id|uname|cat|ls|cmd|powershell|/bin/(?:ba)?sh)\b|\b(?:base64_decode|passthru|system|eval)\s*\()")]
    private static partial Regex WebShellProbe();

    [GeneratedRegex(@"(?i)(?:\bunion\s+(?:all\s+)?select\b|\bor\s+(?:1\s*=\s*1\b|'1'\s*=\s*'1)|\b(?:sleep|benchmark)\s*\(\s*\d+)")]
    private static partial Regex SqlInjection();

    [GeneratedRegex(@"(?i)(?:^|[/=])\.\./|/(?:etc/(?:passwd|shadow)|proc/self)(?:[/?&]|$)")]
    private static partial Regex PathTraversal();

    [GeneratedRegex(@"(?i)/(?:\.env(?:\.(?:local|production|bak))?|\.git/(?:config|HEAD)|\.aws/credentials|\.ssh/id_(?:rsa|ed25519))(?:[?&]|$)")]
    private static partial Regex SensitiveFile();

    [GeneratedRegex(@"(?i)(PHP Fatal error|Parse error|Uncaught Error|Allowed memory size)", RegexOptions.Compiled)]
    private static partial Regex PhpFatal();

    [GeneratedRegex(@"(?i)(PHP Warning|PHP Notice)", RegexOptions.Compiled)]
    private static partial Regex PhpWarn();

    [GeneratedRegex(@"(?i)(oom-kill|Out of memory|killed process)", RegexOptions.Compiled)]
    private static partial Regex DockerOom();

    [GeneratedRegex(@"(?i)(exited with code [1-9]|container .+ died|restarting)", RegexOptions.Compiled)]
    private static partial Regex DockerExit();

    [GeneratedRegex(@"(?i)(level=error|error msg=)", RegexOptions.Compiled)]
    private static partial Regex DockerError();

    [GeneratedRegex(@"(?i)(uncaughtException|UnhandledPromiseRejection|FATAL ERROR)", RegexOptions.Compiled)]
    private static partial Regex NodeCrash();

    [GeneratedRegex(@"(?i)(JavaScript heap out of memory|allocation failed - JavaScript heap)", RegexOptions.Compiled)]
    private static partial Regex NodeOom();

    [GeneratedRegex(@"(?i)(Failed password|authentication failure|Invalid user)", RegexOptions.Compiled)]
    private static partial Regex SshFail();

    [GeneratedRegex(@"(?i)Invalid user\s+\S+", RegexOptions.Compiled)]
    private static partial Regex SshInvalidUser();

    [GeneratedRegex(@"(?i)\bsudo(?:\[\d+\])?:.*(?:authentication failure|\d+ incorrect password)", RegexOptions.NonBacktracking)]
    private static partial Regex SudoFail();

    [GeneratedRegex(@"(?i)(session opened for user root|Accepted .+ for root)", RegexOptions.Compiled)]
    private static partial Regex RootLogin();

    [GeneratedRegex(@"(?i)(No space left on device|ENOSPC)", RegexOptions.Compiled)]
    private static partial Regex DiskFull();

    [GeneratedRegex(@"(?i)segfault at", RegexOptions.Compiled)]
    private static partial Regex Segfault();

    [GeneratedRegex(@"(?i)Out of memory: Killed process", RegexOptions.Compiled)]
    private static partial Regex KernelOom();

    [GeneratedRegex(@"(?i)(?:container[= ]|/|name=)([a-zA-Z0-9][a-zA-Z0-9_.-]{1,64})", RegexOptions.Compiled)]
    private static partial Regex DockerName();

    [GeneratedRegex(@"\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b", RegexOptions.Compiled)]
    private static partial Regex Ipv4();
}
