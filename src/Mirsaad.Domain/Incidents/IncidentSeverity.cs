namespace Mirsaad.Domain.Incidents;

public enum IncidentSeverity
{
    Low = 1,
    Medium = 2,
    High = 3,
    Critical = 4
}

public static class IncidentSeverityExtensions
{
    public static string Label(this IncidentSeverity severity) => severity switch
    {
        IncidentSeverity.Low => "Low",
        IncidentSeverity.Medium => "Medium",
        IncidentSeverity.High => "High",
        IncidentSeverity.Critical => "Critical",
        _ => severity.ToString()
    };

    public static IncidentSeverity Escalate(this IncidentSeverity severity, int steps = 1)
    {
        var next = (int)severity + steps;
        return next >= (int)IncidentSeverity.Critical ? IncidentSeverity.Critical : (IncidentSeverity)next;
    }

    public static IncidentSeverity Max(this IncidentSeverity left, IncidentSeverity right) =>
        (int)left >= (int)right ? left : right;

    public static double BaseRisk(this IncidentSeverity severity) => severity switch
    {
        IncidentSeverity.Low => 18,
        IncidentSeverity.Medium => 42,
        IncidentSeverity.High => 68,
        IncidentSeverity.Critical => 88,
        _ => 10
    };
}
