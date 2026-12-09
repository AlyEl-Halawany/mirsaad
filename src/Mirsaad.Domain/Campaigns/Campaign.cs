using Mirsaad.Domain.Common;

namespace Mirsaad.Domain.Campaigns;

public enum CampaignStatus
{
    Planned = 0,
    Active = 1,
    Closed = 2
}

/// <summary>
/// A campaign is one deliberate deception placement: what it is for, who owns it, and when it is
/// expected to be live. Tokens belong to a campaign so a hit can be read against the story the
/// operator planted.
/// </summary>
public sealed class Campaign
{
    private Campaign()
    {
    }

    public Campaign(string name, string purpose, string owner, DateTime startsAt, DateTime? endsAt = null)
    {
        if (string.IsNullOrWhiteSpace(name))
        {
            throw new DomainException("A campaign needs a name.");
        }

        Id = Guid.NewGuid();
        Name = name.Trim();
        Purpose = purpose.Trim();
        Owner = owner.Trim();
        StartsAt = startsAt;
        EndsAt = endsAt;
        Status = CampaignStatus.Planned;
    }

    public Guid Id { get; private set; }

    public string Name { get; private set; } = string.Empty;

    public string Purpose { get; private set; } = string.Empty;

    public string Owner { get; private set; } = string.Empty;

    public CampaignStatus Status { get; private set; }

    public DateTime StartsAt { get; private set; }

    public DateTime? EndsAt { get; private set; }

    public void Activate(DateTime at)
    {
        if (Status != CampaignStatus.Planned)
        {
            throw new DomainException($"A {Status} campaign cannot be activated.");
        }

        Status = CampaignStatus.Active;
        StartsAt = at;
    }

    public void Close(DateTime at)
    {
        if (Status == CampaignStatus.Closed)
        {
            throw new DomainException("The campaign is already closed.");
        }

        Status = CampaignStatus.Closed;
        EndsAt = at;
    }
}
