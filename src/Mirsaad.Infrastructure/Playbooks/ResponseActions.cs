using Mirsaad.Infrastructure.Data;
using Microsoft.EntityFrameworkCore;
using Mirsaad.Domain.Common;
using Mirsaad.Domain.Detection;
using Mirsaad.Domain.Playbooks;

namespace Mirsaad.Infrastructure.Playbooks;

/// <summary>
/// Takes an evidence snapshot of the incident: the hit payloads that put it together, hashed into
/// the case so a later export can prove nothing was edited after the fact.
/// </summary>
public sealed class SnapshotEvidenceAction(MirsaadDbContext db, IClock clock) : IResponseAction
{
    public string Key => "snapshot-evidence";

    public async Task<ResponseActionResult> ExecuteAsync(ResponseActionContext context, CancellationToken cancellationToken = default)
    {
        var hits = await db.Hits
            .Where(h => h.IncidentId == context.IncidentId)
            .OrderByDescending(h => h.OccurredAt)
            .Take(25)
            .ToListAsync(cancellationToken);

        if (hits.Count == 0)
        {
            return ResponseActionResult.Failed("The incident has no hits to snapshot.");
        }

        var existing = await db.EvidenceItems
            .Where(e => e.IncidentId == context.IncidentId)
            .Select(e => e.Position)
            .ToListAsync(cancellationToken);

        var position = existing.Count == 0 ? 0 : existing.Max() + 1;
        foreach (var hit in hits)
        {
            db.EvidenceItems.Add(new Domain.Evidence.EvidenceItem(
                context.IncidentId,
                "hit-payload",
                $"{hit.Classification} from {hit.SourceIp} at {hit.OccurredAt:u}",
                hit.RawPayload,
                position++,
                clock.UtcNow));
        }

        return ResponseActionResult.Ok($"{hits.Count} hit payloads hashed into the case file");
    }
}

/// <summary>
/// Stops a detonated token from producing more hits. The token stays in the estate and stays visible
/// in the console: quarantine is not deletion, because the record of the placement is the point.
/// </summary>
public sealed class QuarantineTokenAction(MirsaadDbContext db, IClock clock) : IResponseAction
{
    public string Key => "quarantine-token";

    public async Task<ResponseActionResult> ExecuteAsync(ResponseActionContext context, CancellationToken cancellationToken = default)
    {
        var token = await db.Tokens.FirstOrDefaultAsync(t => t.Id == context.TokenId, cancellationToken);
        if (token is null)
        {
            return ResponseActionResult.Failed("The token no longer exists.");
        }

        if (token.Status == Domain.Tokens.TokenStatus.Retired)
        {
            return ResponseActionResult.Failed("A retired token cannot be quarantined.");
        }

        token.Quarantine($"quarantined by playbook after a hit from {context.SourceIp}", clock.UtcNow);
        return ResponseActionResult.Ok($"{token.Label} quarantined; it will not raise further hits");
    }
}

/// <summary>
/// Puts the incident on the on-call channel. This is a notification the platform owns, so it runs
/// without approval; nothing outside the platform changes.
/// </summary>
public sealed class NotifyOnCallAction(MirsaadDbContext db, ILiveNotifier notifier, IClock clock) : IResponseAction
{
    public string Key => "notify-on-call";

    public async Task<ResponseActionResult> ExecuteAsync(ResponseActionContext context, CancellationToken cancellationToken = default)
    {
        var incident = await db.Incidents.FirstOrDefaultAsync(i => i.Id == context.IncidentId, cancellationToken);
        if (incident is null)
        {
            return ResponseActionResult.Failed("The incident no longer exists.");
        }

        incident.AddTimeline(clock.UtcNow, "notification", $"On-call paged for {incident.Reference}.", context.ActorName ?? "playbook");
        await notifier.PublishAsync(
            new LiveEvent(
                "oncall.paged",
                $"On-call paged for {incident.Reference}",
                $"{incident.Title} - severity {incident.Severity}",
                clock.UtcNow,
                incident.Id,
                context.TokenId,
                "alert"),
            cancellationToken);

        return ResponseActionResult.Ok($"on-call paged for {incident.Reference}");
    }
}

/// <summary>
/// Records a block for the source address. The platform does not own a firewall, so it writes the
/// decision down where the responder's own tooling can pick it up, and the case file shows who
/// approved it.
/// </summary>
public sealed class BlockSourceIpAction(MirsaadDbContext db, IClock clock) : IResponseAction
{
    public string Key => "block-source-ip";

    public async Task<ResponseActionResult> ExecuteAsync(ResponseActionContext context, CancellationToken cancellationToken = default)
    {
        var exists = await db.BlockedSources.AnyAsync(
            b => b.SourceIp == context.SourceIp && b.IncidentId == context.IncidentId,
            cancellationToken);

        if (exists)
        {
            return ResponseActionResult.Ok($"{context.SourceIp} was already blocked for this incident");
        }

        db.BlockedSources.Add(new BlockedSource(
            context.SourceIp,
            context.IncidentId,
            "playbook block approved by a responder",
            context.ActorName ?? "playbook",
            clock.UtcNow));

        return ResponseActionResult.Ok($"{context.SourceIp} added to the block list");
    }
}

/// <summary>
/// Opens rotation tasks for the credentials that sat next to the detonated one. Rotation itself is a
/// change to a real system and stays with the team that owns it; this platform refuses to pretend
/// otherwise.
/// </summary>
public sealed class RotateAdjacentCredentialsAction(MirsaadDbContext db, IClock clock) : IResponseAction
{
    public string Key => "rotate-adjacent-credentials";

    public async Task<ResponseActionResult> ExecuteAsync(ResponseActionContext context, CancellationToken cancellationToken = default)
    {
        var token = await db.Tokens.FirstOrDefaultAsync(t => t.Id == context.TokenId, cancellationToken);
        if (token is null)
        {
            return ResponseActionResult.Failed("The token no longer exists.");
        }

        var neighbours = await db.Tokens
            .Where(t => t.AssetId == token.AssetId && t.Id != token.Id && t.Status == Domain.Tokens.TokenStatus.Armed)
            .ToListAsync(cancellationToken);

        foreach (var neighbour in neighbours)
        {
            var already = await db.RotationTasks.AnyAsync(
                r => r.TokenId == neighbour.Id && r.IncidentId == context.IncidentId,
                cancellationToken);
            if (already)
            {
                continue;
            }

            db.RotationTasks.Add(new RotationTask(
                neighbour.Id,
                context.IncidentId,
                $"adjacent to {token.Label} on the same asset, which detonated",
                clock.UtcNow));
        }

        return neighbours.Count == 0
            ? ResponseActionResult.Ok("no other armed credentials on this asset")
            : ResponseActionResult.Ok($"{neighbours.Count} rotation tasks opened for credentials on the same asset");
    }
}

/// <summary>
/// Asks the asset owner to look, without changing anything. Used by the document playbook, where the
/// question is whether a real person opened a file rather than whether a credential was misused.
/// </summary>
public sealed class RequestOwnerReviewAction(MirsaadDbContext db, IClock clock) : IResponseAction
{
    public string Key => "request-owner-review";

    public async Task<ResponseActionResult> ExecuteAsync(ResponseActionContext context, CancellationToken cancellationToken = default)
    {
        var incident = await db.Incidents.FirstOrDefaultAsync(i => i.Id == context.IncidentId, cancellationToken);
        if (incident is null)
        {
            return ResponseActionResult.Failed("The incident no longer exists.");
        }

        var asset = await db.Tokens
            .Where(t => t.Id == context.TokenId)
            .Join(db.Assets, t => t.AssetId, a => a.Id, (t, a) => a)
            .FirstOrDefaultAsync(cancellationToken);

        var owner = asset?.OwnerTeam ?? "the asset owner";
        incident.AddTimeline(clock.UtcNow, "review", $"Review requested from {owner}.", context.ActorName ?? "playbook");
        return ResponseActionResult.Ok($"review requested from {owner}");
    }
}
