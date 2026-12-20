using Mirsaad.Domain.Detection;
using Mirsaad.Domain.Detection.Classification;

namespace Mirsaad.Domain.Sources;

public enum SourceReputationTier
{
    /// <summary>Nothing distinguishes this source yet, so its hits are taken at face value.</summary>
    Unknown = 0,

    /// <summary>Scanner-shaped: many automated verdicts, no interactive use.</summary>
    Automated = 1,

    /// <summary>Has produced at least one human-shaped use, or has mixed evidence.</summary>
    Mixed = 2,

    /// <summary>Human-shaped use with no scanner history behind it.</summary>
    Deliberate = 3
}

/// <summary>A source at a moment in time, with the accumulators already decayed.</summary>
public sealed record SourceReputationSnapshot(
    SourceAddress Address,
    int HitCount,
    int AutomatedHits,
    int InteractiveHits,
    int DeliberateHits,
    int SuppressedHits,
    int TokenCount,
    int CampaignCount,
    int AgentCount,
    int InteractiveAgentCount,
    double ScannerScore,
    double DeliberationScore)
{
    /// <summary>
    /// A source is only dismissed as automated when the evidence is one-sided. A single interactive
    /// submission is enough to take it out of that tier, because the interesting case is exactly the
    /// scanner address that later turns out to be a person.
    /// </summary>
    public SourceReputationTier Tier
    {
        get
        {
            if (InteractiveHits > 0)
            {
                return SourceReputationTier.Mixed;
            }

            if (AutomatedHits >= 3 && AutomatedHits >= HitCount * 0.75)
            {
                return SourceReputationTier.Automated;
            }

            if (DeliberateHits > 0)
            {
                return SourceReputationTier.Mixed;
            }

            if (DeliberationScore > 0 && DeliberationScore >= ScannerScore)
            {
                return SourceReputationTier.Deliberate;
            }

            return SourceReputationTier.Unknown;
        }
    }

    public static SourceReputationSnapshot Empty(string address) =>
        new(SourceAddress.Parse(address), 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
}

/// <summary>
/// How a reputation verdict changes the confidence the classifier reported. Reputation never changes
/// the classification itself: what happened is a fact, how much it counts is the judgement.
/// </summary>
public sealed record SourceReputationAssessment(
    SourceReputationTier Tier,
    double ConfidenceMultiplier,
    double ConfidenceCeiling,
    bool SuppressEscalation,
    string Reason,
    IReadOnlyList<string> Evidence);

/// <summary>The verdict after reputation has been applied, with the reasons that produced it.</summary>
public sealed record ReputationAdjustedVerdict(
    HitClassification Classification,
    double Confidence,
    IReadOnlyList<string> Reasons,
    SourceReputationAssessment Assessment)
{
    public bool EscalationSuppressed => Assessment.SuppressEscalation;
}

public static class SourceReputation
{
    public static readonly TimeSpan DefaultHalfLife = TimeSpan.FromHours(24);

    /// <summary>
    /// Exponential decay with a half-life, so an accumulator halves every time that much time passes.
    /// A clock that moves backwards decays nothing rather than growing the weight.
    /// </summary>
    public static double Decay(double weight, DateTime from, DateTime to, TimeSpan? halfLife = null)
    {
        if (weight <= 0)
        {
            return 0;
        }

        var elapsed = to - from;
        if (elapsed <= TimeSpan.Zero)
        {
            return weight;
        }

        var life = halfLife ?? DefaultHalfLife;
        if (life <= TimeSpan.Zero)
        {
            return weight;
        }

        return weight * Math.Pow(0.5, elapsed.TotalSeconds / life.TotalSeconds);
    }

    /// <summary>
    /// Scores one hit for the profile: what it says about whether this source is a scanner, and what
    /// it says about whether somebody is working a credential by hand.
    /// </summary>
    public static SourceObservation Observe(
        SourceAddress address,
        Guid tokenId,
        Guid campaignId,
        string? userAgent,
        HitClassification classification,
        bool interactive,
        double deliberation,
        DateTime at)
    {
        var agentFamily = SourceAttributionPolicy.AgentFamily(userAgent);
        var scannerShaped = agentFamily == SourceAttributionPolicy.ScannerFamily && !interactive;

        // A scanner presenting a real credential is still a scanner: the classification says what
        // happened, the user agent says who did it, and both are true at once.
        var automated = classification == HitClassification.AutomatedScan || scannerShaped;
        var scannerWeight = classification == HitClassification.AutomatedScan
            ? 1.0
            : scannerShaped
                ? 0.5
                : 0.0;

        var deliberate = classification.IsDeliberate();
        var deliberationWeight = deliberate
            ? 1.0 + deliberation
            : deliberation >= 0.5
                ? deliberation
                : 0.0;

        return new SourceObservation(
            tokenId,
            campaignId,
            agentFamily,
            automated,
            interactive,
            deliberate,
            scannerWeight,
            deliberationWeight);
    }

    public static SourceReputationAssessment Assess(SourceReputationSnapshot snapshot)
    {
        switch (snapshot.Tier)
        {
            case SourceReputationTier.Automated:
                return new SourceReputationAssessment(
                    SourceReputationTier.Automated,
                    0.75,
                    0.45,
                    true,
                    $"{snapshot.AutomatedHits} of {snapshot.HitCount} hits from this address were automated scans and none was an interactive submission, so its volume is discounted rather than counted",
                    [
                        $"automated verdicts: {snapshot.AutomatedHits}",
                        $"interactive submissions: {snapshot.InteractiveHits}",
                        $"distinct user agents: {snapshot.AgentCount}",
                        $"scanner weight: {snapshot.ScannerScore:0.00}"
                    ]);

            case SourceReputationTier.Mixed:
                return new SourceReputationAssessment(
                    SourceReputationTier.Mixed,
                    1.0,
                    1.0,
                    false,
                    "this source has produced human-shaped use before, so its hits are not discounted",
                    [
                        $"interactive submissions: {snapshot.InteractiveHits}",
                        $"deliberate verdicts: {snapshot.DeliberateHits}",
                        $"deliberation weight: {snapshot.DeliberationScore:0.00}"
                    ]);

            case SourceReputationTier.Deliberate:
                return new SourceReputationAssessment(
                    SourceReputationTier.Deliberate,
                    1.0,
                    1.0,
                    false,
                    "this source has only ever produced deliberate use, so its hits are taken at face value",
                    [$"deliberation weight: {snapshot.DeliberationScore:0.00}"]);

            default:
                return new SourceReputationAssessment(
                    SourceReputationTier.Unknown,
                    1.0,
                    1.0,
                    false,
                    "no history for this source, so nothing is added to or taken from the verdict",
                    []);
        }
    }

    /// <summary>
    /// Applies the assessment to a classification. A hit that is itself deliberate is never capped:
    /// an interactive submission from a scanner's address is the case this whole model exists to
    /// keep visible, not the case it exists to suppress.
    /// </summary>
    public static ReputationAdjustedVerdict Apply(
        ClassificationResult result,
        SourceReputationAssessment assessment,
        bool currentHitDeliberate)
    {
        if (currentHitDeliberate || assessment.Tier != SourceReputationTier.Automated)
        {
            return new ReputationAdjustedVerdict(result.Classification, result.Confidence, result.Reasons, assessment);
        }

        var confidence = Math.Round(Math.Clamp(result.Confidence * assessment.ConfidenceMultiplier, 0.05, assessment.ConfidenceCeiling), 3);
        var reasons = result.Reasons
            .Append(assessment.Reason)
            .Append($"confidence capped at {assessment.ConfidenceCeiling:0.00} because the source is automated")
            .ToList();

        return new ReputationAdjustedVerdict(result.Classification, confidence, reasons, assessment);
    }
}
