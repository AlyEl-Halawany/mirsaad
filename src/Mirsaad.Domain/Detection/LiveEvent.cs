namespace Mirsaad.Domain.Detection;

/// <summary>
/// Something worth putting on the console without a refresh. The web layer translates these into
/// SignalR messages; the ingestion service does not know what a socket is.
/// </summary>
public sealed record LiveEvent(
    string Type,
    string Title,
    string Detail,
    DateTime At,
    Guid? IncidentId = null,
    Guid? TokenId = null,
    string Severity = "info");

public interface ILiveNotifier
{
    Task PublishAsync(LiveEvent liveEvent, CancellationToken cancellationToken = default);
}

/// <summary>A notifier that does nothing, for tests and for running without the web host.</summary>
public sealed class NullLiveNotifier : ILiveNotifier
{
    public Task PublishAsync(LiveEvent liveEvent, CancellationToken cancellationToken = default) => Task.CompletedTask;
}
