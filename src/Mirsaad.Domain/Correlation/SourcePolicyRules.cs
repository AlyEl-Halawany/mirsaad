using Mirsaad.Domain.Detection;
using Mirsaad.Domain.Escalation;
using Mirsaad.Domain.Incidents;

namespace Mirsaad.Domain.Correlation;

/// <summary>
/// One hit, clear enough to stand on its own. The volume rules in this file all wait for a second
/// event; this one does not, because the cost of waiting is a credential that is already being used
/// while the case sits at Medium.
/// </summary>
public sealed class DeliberateSpikeRule : ICorrelationRule
{
    public string Name => "deliberate-spike";

    public CorrelationFinding? Evaluate(CorrelationInput input)
    {
        if (input.Source is not { EscalationSuppressed: false } source)
        {
            return null;
        }

        if (!input.Hit.Classification.IsDeliberate())
        {
            return null;
        }

        var threshold = AdaptiveThresholdPolicy.For(source.Tier, source.Shared);
        if (!AdaptiveThresholdPolicy.FastTracks(source.Confidence, source.Deliberation, threshold))
        {
            return null;
        }

        var shape = source.Shared ? "shared" : source.Tier.ToString().ToLowerInvariant();

        return new CorrelationFinding(
            Name,
            $"a single deliberate hit at confidence {source.Confidence:0.00} and deliberation {source.Deliberation:0.00} clears the {threshold.MinimumDeliberation:0.00} bar set for a {shape} source, so the case does not wait for a second event",
            0.3,
            threshold.FastTrackSeverity);
    }
}

/// <summary>
/// Records that a case is one bucket of a shared address rather than one actor, so the analyst reads
/// the severity with the right amount of belief.
/// </summary>
public sealed class SharedSourceAttributionRule : ICorrelationRule
{
    public string Name => "shared-source-attribution";

    public CorrelationFinding? Evaluate(CorrelationInput input)
    {
        if (input.Source is not { Shared: true } source)
        {
            return null;
        }

        return new CorrelationFinding(
            Name,
            $"this case is the {source.CaseKey} bucket of a shared address, not a single actor: {source.SharingReason}",
            0.05);
    }
}

/// <summary>
/// The source is producing more hits than the budget allows. The suppressed count is evidence in its
/// own right: an attacker who floods the intake to bury one real use leaves a number behind.
/// </summary>
public sealed class SourceFloodRule : ICorrelationRule
{
    public const int SuppressedHitsThatEscalate = 20;

    public string Name => "source-flood";

    public CorrelationFinding? Evaluate(CorrelationInput input)
    {
        if (input.Source is not { SuppressedHits: > 0 } source)
        {
            return null;
        }

        var escalate = source.SuppressedHits >= SuppressedHitsThatEscalate;
        return new CorrelationFinding(
            Name,
            escalate
                ? $"{source.SuppressedHits} hits from this address were recorded without escalating because the source exceeded its budget, which is either a flood or a sweep worth containing"
                : $"{source.SuppressedHits} hits from this address were recorded without escalating because the source exceeded its budget",
            0.1,
            escalate ? IncidentSeverity.High : null);
    }
}
