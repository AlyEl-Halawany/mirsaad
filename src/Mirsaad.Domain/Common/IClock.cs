namespace Mirsaad.Domain.Common;

/// <summary>
/// Time is a dependency, not a call to the wall clock, so windows, tolerances and
/// time-to-detect can be tested without sleeping.
/// </summary>
public interface IClock
{
    DateTime UtcNow { get; }
}
