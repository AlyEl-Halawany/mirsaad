namespace Mirsaad.Domain.Sources;

/// <summary>Whether a hit is allowed to move a case, and why.</summary>
public sealed record IngestAdmission(
    bool Admitted,
    bool MustAdmit,
    int SuppressedInWindow,
    string Reason);

/// <summary>
/// A per-source ceiling on how much a single address can move the case board. Hits are still
/// recorded when the ceiling is hit, because throwing evidence away to save a database write is the
/// wrong trade for a platform whose job is to keep evidence. What stops is escalation.
/// </summary>
public static class SourceRateLimit
{
    public static readonly TimeSpan Window = TimeSpan.FromMinutes(5);

    /// <summary>
    /// A scanner gets a small budget, an unknown source a moderate one, and a source with human
    /// history a large one. The ordering is the point: the budget follows how much the platform
    /// already trusts what this address says.
    /// </summary>
    public static int CapacityFor(SourceReputationTier tier) => tier switch
    {
        SourceReputationTier.Automated => 4,
        SourceReputationTier.Unknown => 12,
        SourceReputationTier.Mixed => 24,
        SourceReputationTier.Deliberate => 60,
        _ => 12
    };

    public static IngestAdmission Evaluate(SourceProfile profile, SourceReputationTier tier, bool mustAdmit, DateTime at)
    {
        var capacity = CapacityFor(tier);

        if (mustAdmit)
        {
            profile.Admit(at);
            return new IngestAdmission(
                true,
                true,
                profile.SuppressedHits,
                "the hit is a deliberate use or carries high confidence, so it is never rate limited");
        }

        var admitted = profile.AdmittedWithin(at);
        if (admitted < capacity)
        {
            profile.Admit(at);
            return new IngestAdmission(true, false, profile.SuppressedHits, $"{admitted + 1} of {capacity} hits this window are within budget");
        }

        profile.RecordSuppression(at);
        return new IngestAdmission(
            false,
            false,
            profile.SuppressedHits,
            $"{admitted} hits from this address in the last {Window.TotalMinutes:0} minutes reached the budget of {capacity} for a {tier.ToString().ToLowerInvariant()} source, so this hit is recorded without escalating the case");
    }
}
