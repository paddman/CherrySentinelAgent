using CherrySentinel.Shared.Models;

namespace CherrySentinel.Core.Abstractions;

public interface IDetectionEngine
{
    int EventWindowMinutes { get; }
    Task InitializeAsync(CancellationToken cancellationToken);
    Task<IReadOnlyList<DetectionAlert>> EvaluateAsync(
        IReadOnlyList<SecurityEventRecord> recentEvents,
        IReadOnlyList<NetworkConnectionRecord> recentConnections,
        CancellationToken cancellationToken);
}
