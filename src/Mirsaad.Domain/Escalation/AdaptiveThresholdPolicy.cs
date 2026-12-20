using Mirsaad.Domain.Incidents;
using Mirsaad.Domain.Sources;

namespace Mirsaad.Domain.Escalation;

/// <summary>How much evidence this particular source has to produce before its hit moves a case.</summary>
public sealed record EscalationThreshold(
    double MinimumDeliberation,
    int CorroboratingSignalsRequired,
    IncidentSeverity FastTrackSeverity,
    string Reason);

/// <summary>
/// The escalation threshold is not a constant. A source with no history has to clear a lower bar
/// than a scanner whose volume already means nothing, and a shared address has to clear a higher one
/// than a dedicated address because its hits are not one actor's hits.
/// </summary>
public static class AdaptiveThresholdPolicy
{
    /// <summary>Confidence below which no single hit is allowed to reach the top of the board.</summary>
    public const double ConfidenceForFastTrack = 0.9;

    public static EscalationThreshold For(SourceReputationTier tier, bool shared)
    {
        if (shared)
        {
            return new EscalationThreshold(
                0.85,
                2,
                IncidentSeverity.Critical,
                "the source is shared, so a single hit cannot be attributed to one actor and needs corroboration");
        }

        return tier switch
        {
            SourceReputationTier.Automated => new EscalationThreshold(
                0.85,
                2,
                IncidentSeverity.Critical,
                "the source is automated, so only a hit that is deliberately unlike its history fast-tracks"),

            SourceReputationTier.Deliberate => new EscalationThreshold(
                0.45,
                1,
                IncidentSeverity.Critical,
                "the source has only ever produced deliberate use, so one clear hit is enough"),

            SourceReputationTier.Mixed => new EscalationThreshold(
                0.6,
                1,
                IncidentSeverity.Critical,
                "the source has produced human-shaped use before, so one clear hit is enough"),

            _ => new EscalationThreshold(
                0.6,
                1,
                IncidentSeverity.Critical,
                "an unknown source clears the bar on one clear hit, because waiting for a second costs the case")
        };
    }

    /// <summary>
    /// Whether this hit alone is enough to take a case straight to the top. This is the single
    /// deliberate use the brief asks to keep fast: it is not gated on a second hit arriving.
    /// </summary>
    public static bool FastTracks(double confidence, double deliberation, EscalationThreshold threshold) =>
        confidence >= ConfidenceForFastTrack && deliberation >= threshold.MinimumDeliberation;

    public static double DeliberationNeeded(SourceReputationTier tier, bool shared) => For(tier, shared).MinimumDeliberation;
}
