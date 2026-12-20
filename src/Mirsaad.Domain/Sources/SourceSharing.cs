namespace Mirsaad.Domain.Sources;

/// <summary>
/// Whether one address stands for one actor. This is the difference between a case and a queue: a
/// carrier NAT address that touches four planted tokens is four subscribers, and merging them into
/// one critical case is how a responder learns to ignore critical cases.
/// </summary>
public sealed record SharedSourceAssessment(
    bool Shared,
    double Confidence,
    string Reason,
    IReadOnlyList<string> Evidence)
{
    public static SharedSourceAssessment Single(string reason = "nothing suggests more than one actor behind this address") =>
        new(false, 0, reason, []);
}

public static class SharedSourceDetector
{
    /// <summary>Distinct interactive user agents that cannot plausibly be one person.</summary>
    public const int InteractiveAgentsThatImplySharing = 2;

    /// <summary>Distinct user agents, interactive or not, that imply a pool rather than one tool.</summary>
    public const int AgentsThatImplyPooling = 3;

    public static SharedSourceAssessment Assess(SourceReputationSnapshot snapshot, int hitsInWindow, bool interactive)
    {
        if (snapshot.Address.CarrierGradeNat)
        {
            return new SharedSourceAssessment(
                true,
                0.9,
                $"the source is inside {snapshot.Address.Prefix}, which is carrier-grade NAT: the address belongs to the carrier, not to the actor",
                ["address range is 100.64.0.0/10"]);
        }

        if (snapshot.Address.PrivateSpace && snapshot.InteractiveAgentCount >= InteractiveAgentsThatImplySharing)
        {
            return new SharedSourceAssessment(
                true,
                0.7,
                $"the source is a private address reached by {snapshot.InteractiveAgentCount} different interactive user agents, which is a gateway or a VPN concentrator rather than one host",
                [
                    $"private range: {snapshot.Address.Prefix}",
                    $"interactive user agents: {snapshot.InteractiveAgentCount}"
                ]);
        }

        if (snapshot.AgentCount >= AgentsThatImplyPooling && snapshot.CampaignCount >= 2)
        {
            return new SharedSourceAssessment(
                true,
                0.65,
                $"{snapshot.AgentCount} different user agents reached tokens from {snapshot.CampaignCount} campaigns through this address, which is a proxy pool or a shared build runner",
                [
                    $"distinct user agents: {snapshot.AgentCount}",
                    $"distinct campaigns: {snapshot.CampaignCount}",
                    $"distinct tokens: {snapshot.TokenCount}"
                ]);
        }

        if (!interactive &&
            snapshot.HitCount >= 8 &&
            snapshot.TokenCount >= 2 &&
            hitsInWindow >= 6 &&
            snapshot.AgentCount <= 2)
        {
            return new SharedSourceAssessment(
                true,
                0.6,
                $"a burst of {hitsInWindow} automated hits across {snapshot.TokenCount} planted tokens from one address and one user agent is the shape of a shared build runner, not one intruder",
                [
                    $"hits in window: {hitsInWindow}",
                    $"distinct tokens: {snapshot.TokenCount}",
                    $"distinct user agents: {snapshot.AgentCount}"
                ]);
        }

        return SharedSourceAssessment.Single();
    }
}
