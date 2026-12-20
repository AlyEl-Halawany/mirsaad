using Mirsaad.Domain.Sources;

namespace Mirsaad.Domain.Correlation;

/// <summary>
/// What the detection pipeline already knows about the source behind a hit when the rules run. The
/// rules stay pure functions, so everything they are allowed to weigh is passed in here rather than
/// looked up from inside a rule.
/// </summary>
public sealed record SourceContext(
    SourceReputationTier Tier,
    bool Shared,
    string SharingReason,
    double Deliberation,
    double Confidence,
    bool EscalationSuppressed,
    int SuppressedHits,
    string CaseKey)
{
    public static SourceContext Unknown(string caseKey) => new(
        SourceReputationTier.Unknown,
        false,
        string.Empty,
        0,
        0,
        false,
        0,
        caseKey);
}
