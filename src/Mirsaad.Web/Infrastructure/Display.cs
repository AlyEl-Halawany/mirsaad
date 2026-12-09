using System.Globalization;
using Mirsaad.Domain;
using Mirsaad.Domain.Common;
using Mirsaad.Domain.Incidents;
using Mirsaad.Domain.Tokens;

namespace Mirsaad.Web.Infrastructure;

/// <summary>
/// Presentation helpers. Keeping the formatting here means the pages stay markup and the same
/// convention (tabular times, short relative ages, severity classes) is used everywhere.
/// </summary>
public static class Display
{
    public static string Age(DateTime? at, DateTime now)
    {
        if (at is null)
        {
            return "never";
        }

        var delta = now - at.Value;
        if (delta < TimeSpan.Zero)
        {
            delta = TimeSpan.Zero;
        }

        return delta.TotalMinutes switch
        {
            < 1 => "just now",
            < 60 => $"{(int)delta.TotalMinutes}m ago",
            < 60 * 24 => $"{(int)delta.TotalHours}h ago",
            _ => $"{(int)delta.TotalDays}d ago"
        };
    }

    public static string Stamp(DateTime? at) =>
        at is null ? "—" : Utc.Normalise(at.Value).ToLocalTime().ToString("dd MMM HH:mm", CultureInfo.InvariantCulture);

    public static string SeverityClass(IncidentSeverity severity) => severity switch
    {
        IncidentSeverity.Critical => "sev sev-critical",
        IncidentSeverity.High => "sev sev-high",
        IncidentSeverity.Medium => "sev sev-medium",
        _ => "sev sev-low"
    };

    public static string StatusClass(IncidentStatus status) => status switch
    {
        IncidentStatus.Open => "state state-open",
        IncidentStatus.Triaged => "state state-triaged",
        IncidentStatus.Contained => "state state-contained",
        IncidentStatus.Closed => "state state-closed",
        _ => "state state-false"
    };

    public static string TokenStatusClass(TokenStatus status) => status switch
    {
        TokenStatus.Armed => "state state-armed",
        TokenStatus.Quarantined => "state state-quarantined",
        TokenStatus.Retired => "state state-closed",
        _ => "state state-draft"
    };

    public static string Percent(double value) => value.ToString("0.00", CultureInfo.InvariantCulture);

    public static string Hours(double? value) => value is null ? "—" : $"{value.Value:0.0}h";

    public static string Short(string value, int length) =>
        value.Length <= length ? value : value[..length] + "…";
}
