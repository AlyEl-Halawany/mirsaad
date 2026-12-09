namespace Mirsaad.Domain.Common;

/// <summary>
/// Timestamps are UTC everywhere. SQLite hands a stored value back with an unspecified kind, so
/// anything that converts to a local zone or formats for a person goes through here first rather than
/// silently treating a UTC value as local time.
/// </summary>
public static class Utc
{
    public static DateTime Normalise(DateTime value) => value.Kind switch
    {
        DateTimeKind.Utc => value,
        DateTimeKind.Local => value.ToUniversalTime(),
        _ => DateTime.SpecifyKind(value, DateTimeKind.Utc)
    };
}
