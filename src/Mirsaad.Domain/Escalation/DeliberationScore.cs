namespace Mirsaad.Domain.Escalation;

/// <summary>
/// The independent signals one hit carries about whether a person is doing this on purpose. Every
/// input is something the platform can observe without trusting the attacker's self-description.
/// </summary>
public sealed record DeliberationSignals(
    bool InteractiveSubmission,
    bool DormantToken,
    bool OffHours,
    bool LowAndSlow,
    bool SignedSurface,
    bool BrowserAgent,
    int RequestsFromSourceInWindow)
{
    public static DeliberationSignals None => new(false, false, false, false, false, false, 1);
}

/// <summary>
/// A single number in 0..1 for "this looks deliberate". It exists so the escalation policy has one
/// thing to threshold on rather than five booleans in five places.
/// </summary>
public static class DeliberationScore
{
    public const double InteractiveSubmission = 0.35;
    public const double DormantToken = 0.20;
    public const double LowAndSlow = 0.20;
    public const double SignedSurface = 0.12;
    public const double BrowserAgent = 0.10;
    public const double OffHours = 0.08;
    public const double ScannerVolumePenalty = 0.15;

    /// <summary>Volume at which an automated source's noise starts to subtract from deliberation.</summary>
    public const int VolumeThatReadsAsNoise = 20;

    public static double Compute(DeliberationSignals signals)
    {
        var score = 0.0;

        if (signals.InteractiveSubmission)
        {
            score += InteractiveSubmission;
        }

        if (signals.DormantToken)
        {
            score += DormantToken;
        }

        if (signals.LowAndSlow)
        {
            score += LowAndSlow;
        }

        if (signals.SignedSurface)
        {
            score += SignedSurface;
        }

        if (signals.BrowserAgent)
        {
            score += BrowserAgent;
        }

        if (signals.OffHours)
        {
            score += OffHours;
        }

        // Volume is the scanner's signature, not the intruder's. An interactive submission is exempt,
        // because a person who fills in a form and then retries is still a person.
        if (!signals.InteractiveSubmission && signals.RequestsFromSourceInWindow >= VolumeThatReadsAsNoise)
        {
            score -= ScannerVolumePenalty;
        }

        return Math.Round(Math.Clamp(score, 0, 1), 3);
    }
}
