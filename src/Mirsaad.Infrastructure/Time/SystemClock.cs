using Mirsaad.Domain.Common;

namespace Mirsaad.Infrastructure.Time;

public sealed class SystemClock : IClock
{
    public DateTime UtcNow => DateTime.UtcNow;
}

/// <summary>A clock that can be moved, so window rules and time-to-detect are testable.</summary>
public sealed class TestClock(DateTime start) : IClock
{
    public DateTime UtcNow { get; private set; } = start;

    public void Advance(TimeSpan by) => UtcNow += by;

    public void Set(DateTime to) => UtcNow = to;
}
