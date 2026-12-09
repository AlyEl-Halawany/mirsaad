using Microsoft.AspNetCore.SignalR;
using Mirsaad.Domain.Detection;

namespace Mirsaad.Web.Hubs;

/// <summary>
/// The live console socket. Every hit, escalation, playbook step and approval lands here, so an open
/// console updates itself instead of asking the analyst to refresh.
/// </summary>
public sealed class LiveHub : Hub
{
    public const string Path = "/hubs/live";

    public override async Task OnConnectedAsync()
    {
        await Clients.Caller.SendAsync("connected", DateTime.UtcNow);
        await base.OnConnectedAsync();
    }
}
