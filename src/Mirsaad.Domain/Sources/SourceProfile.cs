using Mirsaad.Domain.Common;

namespace Mirsaad.Domain.Sources;

/// <summary>
/// What the platform has learned about one source address. The accumulators are decayed, so a
/// scanner that stopped sweeping last week does not keep a source looking automated forever, and a
/// quiet source that starts working a credential is not buried under its own history.
/// </summary>
public sealed class SourceProfile
{
    private const int RememberedIdentities = 32;

    private SourceProfile()
    {
    }

    public SourceProfile(SourceAddress address, DateTime at)
    {
        if (string.IsNullOrWhiteSpace(address.Address))
        {
            throw new DomainException("A source profile needs an address.");
        }

        Id = Guid.NewGuid();
        Address = address.Address;
        Prefix = address.Prefix;
        SharedReason = address.SharedReason;
        FirstSeenAt = at;
        LastSeenAt = at;
        ScoreUpdatedAt = at;
        WindowStartedAt = at;
    }

    public Guid Id { get; private set; }

    public string Address { get; private set; } = string.Empty;

    public string Prefix { get; private set; } = "unknown";

    /// <summary>Non-null when the address is shared before any behaviour is observed.</summary>
    public string? SharedReason { get; private set; }

    public DateTime FirstSeenAt { get; private set; }

    public DateTime LastSeenAt { get; private set; }

    public int HitCount { get; private set; }

    public int AutomatedHits { get; private set; }

    public int InteractiveHits { get; private set; }

    public int DeliberateHits { get; private set; }

    public int SuppressedHits { get; private set; }

    /// <summary>Decayed accumulator: how much scanner-shaped behaviour this source has produced.</summary>
    public double ScannerWeight { get; private set; }

    /// <summary>Decayed accumulator: how much deliberate, human-shaped behaviour this source has produced.</summary>
    public double DeliberationWeight { get; private set; }

    public DateTime ScoreUpdatedAt { get; private set; }

    public DateTime WindowStartedAt { get; private set; }

    public int AdmittedInWindow { get; private set; }

    public DateTime? LastSuppressionAt { get; private set; }

    public List<Guid> Tokens { get; private set; } = [];

    public List<Guid> Campaigns { get; private set; } = [];

    public List<string> Agents { get; private set; } = [];

    public List<string> InteractiveAgents { get; private set; } = [];

    public double ScannerScoreAt(DateTime at) => SourceReputation.Decay(ScannerWeight, ScoreUpdatedAt, at);

    public double DeliberationScoreAt(DateTime at) => SourceReputation.Decay(DeliberationWeight, ScoreUpdatedAt, at);

    public SourceReputationTier TierAt(DateTime at) => SnapshotAt(at).Tier;

    public SourceReputationSnapshot SnapshotAt(DateTime at) => new(
        SourceAddress.Parse(Address),
        HitCount,
        AutomatedHits,
        InteractiveHits,
        DeliberateHits,
        SuppressedHits,
        Tokens.Count,
        Campaigns.Count,
        Agents.Count,
        InteractiveAgents.Count,
        ScannerScoreAt(at),
        DeliberationScoreAt(at));

    /// <summary>
    /// Folds one hit into the profile and reports which identities it introduced, so a caller can
    /// tell a source meeting its second token from one meeting its two hundredth.
    /// </summary>
    public SourceProfileDelta Observe(SourceObservation observation, DateTime at)
    {
        var newToken = Tokens.Count < RememberedIdentities && !Tokens.Contains(observation.TokenId);
        var newCampaign = Campaigns.Count < RememberedIdentities && !Campaigns.Contains(observation.CampaignId);
        var newAgent = !string.IsNullOrEmpty(observation.AgentFamily) &&
                       Agents.Count < RememberedIdentities &&
                       !Agents.Contains(observation.AgentFamily);
        var newInteractiveAgent = observation.Interactive &&
                                  !string.IsNullOrEmpty(observation.AgentFamily) &&
                                  InteractiveAgents.Count < RememberedIdentities &&
                                  !InteractiveAgents.Contains(observation.AgentFamily);

        if (newToken)
        {
            Tokens.Add(observation.TokenId);
        }

        if (newCampaign)
        {
            Campaigns.Add(observation.CampaignId);
        }

        if (newAgent)
        {
            Agents.Add(observation.AgentFamily);
        }

        if (newInteractiveAgent)
        {
            InteractiveAgents.Add(observation.AgentFamily);
        }

        ScannerWeight = ScannerScoreAt(at) + observation.ScannerWeight;
        DeliberationWeight = DeliberationScoreAt(at) + observation.DeliberationWeight;
        ScoreUpdatedAt = at;
        LastSeenAt = at;
        HitCount++;

        if (observation.Automated)
        {
            AutomatedHits++;
        }

        if (observation.Interactive)
        {
            InteractiveHits++;
        }

        if (observation.Deliberate)
        {
            DeliberateHits++;
        }

        return new SourceProfileDelta(newToken, newCampaign, newAgent, newInteractiveAgent);
    }

    public void RecordSuppression(DateTime at, int count = 1)
    {
        SuppressedHits += count;
        LastSuppressionAt = at;
    }

    /// <summary>Hits admitted inside the current window, or zero when the window has rolled over.</summary>
    public int AdmittedWithin(DateTime at) =>
        at - WindowStartedAt >= SourceRateLimit.Window ? 0 : AdmittedInWindow;

    public void Admit(DateTime at)
    {
        if (at - WindowStartedAt >= SourceRateLimit.Window)
        {
            WindowStartedAt = at;
            AdmittedInWindow = 0;
        }

        AdmittedInWindow++;
    }
}

public sealed record SourceProfileDelta(
    bool NewToken,
    bool NewCampaign,
    bool NewAgent,
    bool NewInteractiveAgent);

/// <summary>What one hit teaches the profile about the source behind it.</summary>
public sealed record SourceObservation(
    Guid TokenId,
    Guid CampaignId,
    string AgentFamily,
    bool Automated,
    bool Interactive,
    bool Deliberate,
    double ScannerWeight,
    double DeliberationWeight);
