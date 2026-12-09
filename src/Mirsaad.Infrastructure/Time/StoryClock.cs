using Mirsaad.Domain.Common;

namespace Mirsaad.Infrastructure.Time;

/// <summary>
/// A clock the seeding story moves as it replays two weeks of hits, so seeded incidents carry the
/// timestamps they would have had in production instead of all landing at the moment of seeding.
/// </summary>
public sealed class StoryClock(DateTime start) : IClock
{
    public DateTime UtcNow { get; private set; } = start;

    public void Set(DateTime to) => UtcNow = to;
}
