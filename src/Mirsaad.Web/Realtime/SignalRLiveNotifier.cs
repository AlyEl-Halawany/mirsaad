using Microsoft.AspNetCore.SignalR;
using Mirsaad.Domain.Detection;
using Mirsaad.Web.Hubs;

namespace Mirsaad.Web.Realtime;

/// <summary>
/// Bridges the domain's live events onto the socket. The domain publishes a record; this decides what
/// the browser receives, which keeps the ingestion pipeline free of transport concerns.
/// </summary>
public sealed class SignalRLiveNotifier(IHubContext<LiveHub> hub, ILogger<SignalRLiveNotifier> logger) : ILiveNotifier
{
    public async Task PublishAsync(LiveEvent liveEvent, CancellationToken cancellationToken = default)
    {
        try
        {
            await hub.Clients.All.SendAsync(
                "mirsaad.event",
                new
                {
                    type = liveEvent.Type,
                    title = liveEvent.Title,
                    detail = liveEvent.Detail,
                    at = liveEvent.At,
                    incidentId = liveEvent.IncidentId,
                    tokenId = liveEvent.TokenId,
                    severity = liveEvent.Severity
                },
                cancellationToken);
        }
        catch (Exception ex)
        {
            // A console that is not listening must never fail the detection pipeline.
            logger.LogWarning(ex, "Could not publish live event {Type}.", liveEvent.Type);
        }
    }
}
