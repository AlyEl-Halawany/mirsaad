namespace Mirsaad.Domain.Correlation;

public interface IHitHistory
{
    Task<IReadOnlyList<HitRecord>> RecentBySourceAsync(
        string sourceIp,
        DateTime since,
        CancellationToken cancellationToken = default);

    Task<IReadOnlyList<HitRecord>> RecentByTokenAsync(
        Guid tokenId,
        DateTime since,
        CancellationToken cancellationToken = default);
}
