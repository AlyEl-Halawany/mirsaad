using Mirsaad.Domain.Incidents;
using Mirsaad.Domain.Tokens;

namespace Mirsaad.Domain.Reporting;

public sealed record TokenSnapshot(
    Guid TokenId,
    TokenKind Kind,
    Guid AssetId,
    TokenStatus Status,
    DateTime? ArmedAt,
    DateTime? LastHitAt,
    int HitCount);

public sealed record IncidentSnapshot(
    Guid IncidentId,
    IncidentSeverity Severity,
    IncidentStatus Status,
    DateTime OpenedAt,
    DateTime? AcknowledgedAt,
    DateTime? ContainedAt,
    int DetectionCount);

public sealed record RuleAttribution(string Rule, int Incidents, double Share);

public sealed record CoverageReport(
    int ArmedTokens,
    int DetonatedTokens,
    double DetonationRate,
    double? MeanTimeToDetectHours,
    double? MeanTimeToContainHours,
    double FalsePositiveRate,
    int ColdTokens,
    int OpenIncidents,
    int CriticalOpen,
    IReadOnlyList<RuleAttribution> Attribution);

/// <summary>
/// The numbers a deception programme is actually judged on: how much of it has ever fired, how long
/// it took to notice, how much of it is noise, and how much of it is decoration nobody has touched.
/// </summary>
public static class MetricsCalculator
{
    public static CoverageReport Build(
        IEnumerable<TokenSnapshot> tokens,
        IEnumerable<IncidentSnapshot> incidents,
        IReadOnlyDictionary<string, int> ruleIncidentCounts,
        DateTime now,
        TimeSpan? coldAfter = null)
    {
        var tokenList = tokens.ToList();
        var incidentList = incidents.ToList();
        var threshold = coldAfter ?? TimeSpan.FromDays(7);

        var armed = tokenList.Count(t => t.Status is TokenStatus.Armed or TokenStatus.Quarantined or TokenStatus.Retired);
        var detonated = tokenList.Where(t => t.HitCount > 0).ToList();

        var detectSamples = detonated
            .Where(t => t.ArmedAt is not null && t.LastHitAt is not null)
            .Select(t => (t.LastHitAt!.Value - t.ArmedAt!.Value).TotalHours)
            .Where(h => h >= 0)
            .ToList();

        var containSamples = incidentList
            .Where(i => i.ContainedAt is not null)
            .Select(i => (i.ContainedAt!.Value - i.OpenedAt).TotalHours)
            .Where(h => h >= 0)
            .ToList();

        var falsePositives = incidentList.Count(i => i.Status == IncidentStatus.FalsePositive);
        var cold = tokenList.Count(t =>
            t.Status == TokenStatus.Armed &&
            t.HitCount == 0 &&
            t.ArmedAt is not null &&
            now - t.ArmedAt.Value >= threshold);

        var open = incidentList.Count(i => i.Status is IncidentStatus.Open or IncidentStatus.Triaged or IncidentStatus.Contained);
        var criticalOpen = incidentList.Count(i =>
            i.Severity == IncidentSeverity.Critical &&
            i.Status is IncidentStatus.Open or IncidentStatus.Triaged);

        var totalIncidents = Math.Max(1, incidentList.Count);
        var attributed = ruleIncidentCounts
            .Select(pair => new RuleAttribution(pair.Key, pair.Value, Math.Round((double)pair.Value / totalIncidents, 3)))
            .OrderByDescending(a => a.Incidents)
            .ThenBy(a => a.Rule, StringComparer.Ordinal)
            .ToList();

        return new CoverageReport(
            armed,
            detonated.Count,
            armed == 0 ? 0 : Math.Round((double)detonated.Count / armed, 3),
            detectSamples.Count == 0 ? null : Math.Round(detectSamples.Average(), 1),
            containSamples.Count == 0 ? null : Math.Round(containSamples.Average(), 1),
            incidentList.Count == 0 ? 0 : Math.Round((double)falsePositives / incidentList.Count, 3),
            cold,
            open,
            criticalOpen,
            attributed);
    }
}
