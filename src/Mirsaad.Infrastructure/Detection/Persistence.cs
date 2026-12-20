using Mirsaad.Infrastructure.Data;
using Microsoft.EntityFrameworkCore;
using Mirsaad.Domain.Correlation;
using Mirsaad.Domain.Detection;
using Mirsaad.Domain.Tokens;
using Mirsaad.Domain.Detection.Ingest;
using Mirsaad.Domain.Tokens;

namespace Mirsaad.Infrastructure.Detection;

/// <summary>
/// Resolves a tag or a fingerprint back to a token. Two indexed lookups, which is the whole cost of
/// recognising a planted secret: the platform never scans its token table.
/// </summary>
public sealed class EfTokenLookup(MirsaadDbContext db) : ITokenLookup
{
    public async Task<Guid?> FindByTagAsync(string tag, CancellationToken cancellationToken = default)
    {
        var normalised = TokenTags.Normalise(tag);
        return await db.Tokens
            .Where(t => t.Tag == normalised)
            .Select(t => (Guid?)t.Id)
            .FirstOrDefaultAsync(cancellationToken);
    }

    public async Task<Guid?> FindByFingerprintAsync(string fingerprint, CancellationToken cancellationToken = default)
    {
        return await db.Tokens
            .Where(t => t.Fingerprint == fingerprint)
            .Select(t => (Guid?)t.Id)
            .FirstOrDefaultAsync(cancellationToken);
    }
}

/// <summary>
/// The history the correlation rules read. Bounded by the window the widest rule uses, so an
/// incident decision costs two indexed queries rather than a scan of every hit ever recorded.
/// </summary>
public sealed class EfHitHistory(MirsaadDbContext db) : IHitHistory
{
    private const int MaxRows = 500;

    public async Task<IReadOnlyList<HitRecord>> RecentBySourceAsync(
        string sourceIp,
        DateTime since,
        CancellationToken cancellationToken = default) =>
        await QueryAsync(h => h.SourceIp == sourceIp && h.OccurredAt >= since, cancellationToken);

    public async Task<IReadOnlyList<HitRecord>> RecentByTokenAsync(
        Guid tokenId,
        DateTime since,
        CancellationToken cancellationToken = default) =>
        await QueryAsync(h => h.TokenId == tokenId && h.OccurredAt >= since, cancellationToken);

    private async Task<IReadOnlyList<HitRecord>> QueryAsync(
        System.Linq.Expressions.Expression<Func<Hit, bool>> predicate,
        CancellationToken cancellationToken)
    {
        var rows = await db.Hits
            .Where(predicate)
            .OrderByDescending(h => h.OccurredAt)
            .Take(MaxRows)
            .Join(
                db.Tokens,
                h => h.TokenId,
                t => t.Id,
                (h, t) => new
                {
                    HitId = h.Id,
                    TokenId = t.Id,
                    t.CampaignId,
                    h.SourceIp,
                    h.OccurredAt,
                    t.SeverityIfTouched,
                    h.Classification,
                    h.Method,
                    h.Path,
                    h.UserAgent
                })
            .ToListAsync(cancellationToken);

        return rows
            .Select(row => new HitRecord(
                row.HitId,
                row.TokenId,
                row.CampaignId,
                row.SourceIp,
                row.OccurredAt,
                row.SeverityIfTouched,
                row.Classification,
                row.Method,
                row.Path,
                row.UserAgent))
            .ToList();
    }
}

/// <summary>
/// Replay protection backed by a primary key rather than process memory, so two instances behind a
/// load balancer cannot both accept the same webhook.
/// </summary>
public sealed class EfReplayGuard(MirsaadDbContext db) : IReplayGuard
{
    public async Task<bool> TryRegisterAsync(string key, DateTime now, CancellationToken cancellationToken = default)
    {
        if (await db.ReplayKeys.AnyAsync(k => k.Key == key, cancellationToken))
        {
            return false;
        }

        db.ReplayKeys.Add(new ReplayKey(key, now));
        try
        {
            await db.SaveChangesAsync(cancellationToken);
            return true;
        }
        catch (DbUpdateException)
        {
            // Another instance won the race. The event is a replay for us too.
            db.Entry(new ReplayKey(key, now)).State = EntityState.Detached;
            return false;
        }
    }
}
