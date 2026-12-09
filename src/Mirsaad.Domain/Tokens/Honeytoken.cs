using Mirsaad.Domain.Common;
using Mirsaad.Domain.Incidents;

namespace Mirsaad.Domain.Tokens;

/// <summary>
/// A planted credential, endpoint or document. The token stores what is needed to recognise it
/// (a tag, a fingerprint) and nothing that would let anyone reconstruct the secret itself.
/// </summary>
public sealed class Honeytoken
{
    private Honeytoken()
    {
    }

    public Honeytoken(
        Guid campaignId,
        Guid assetId,
        TokenKind kind,
        string label,
        GeneratedCredential credential,
        IncidentSeverity severityIfTouched,
        string? placementHint = null,
        string? notes = null,
        DateTime? createdAt = null)
    {
        if (string.IsNullOrWhiteSpace(label))
        {
            throw new DomainException("A token needs a label.");
        }

        Id = Guid.NewGuid();
        CampaignId = campaignId;
        AssetId = assetId;
        Kind = kind;
        Label = label.Trim();
        Tag = credential.Tag;
        PublicIdentifier = credential.PublicIdentifier;
        Fingerprint = credential.Fingerprint;
        SeverityIfTouched = severityIfTouched;
        PlacementHint = placementHint;
        BeaconPath = credential.BeaconPath;
        Notes = notes;
        Status = TokenStatus.Draft;
        CreatedAt = createdAt ?? DateTime.UtcNow;
    }

    public Guid Id { get; private set; }

    public Guid CampaignId { get; private set; }

    public Guid AssetId { get; private set; }

    public TokenKind Kind { get; private set; }

    public string Label { get; private set; } = string.Empty;

    public string Tag { get; private set; } = string.Empty;

    public string PublicIdentifier { get; private set; } = string.Empty;

    public string Fingerprint { get; private set; } = string.Empty;

    public IncidentSeverity SeverityIfTouched { get; private set; }

    public TokenStatus Status { get; private set; }

    public DateTime CreatedAt { get; private set; }

    public DateTime? ArmedAt { get; private set; }

    public DateTime? RetiredAt { get; private set; }

    public DateTime? LastHitAt { get; private set; }

    public int HitCount { get; private set; }

    public string? PlacementHint { get; private set; }

    public string? BeaconPath { get; private set; }

    public string? Notes { get; private set; }

    public string? QuarantineReason { get; private set; }

    public bool HasDetonated => HitCount > 0;

    public void Arm(DateTime at)
    {
        if (Status != TokenStatus.Draft)
        {
            throw new DomainException($"A {Status} token cannot be armed.");
        }

        Status = TokenStatus.Armed;
        ArmedAt = at;
    }

    public void RecordHit(DateTime at)
    {
        if (!Status.CanDetonate())
        {
            throw new DomainException($"A {Status} token cannot detonate.");
        }

        HitCount++;
        LastHitAt = at;
    }

    public void Quarantine(string reason, DateTime at)
    {
        if (Status == TokenStatus.Retired)
        {
            throw new DomainException("A retired token cannot be quarantined.");
        }

        Status = TokenStatus.Quarantined;
        QuarantineReason = string.IsNullOrWhiteSpace(reason) ? "quarantined" : reason.Trim();
    }

    public void Retire(DateTime at)
    {
        Status = TokenStatus.Retired;
        RetiredAt = at;
    }

    /// <summary>Days the token sat armed and silent before it was touched.</summary>
    public double? DormancyDays => ArmedAt is { } armed && LastHitAt is { } hit
        ? Math.Round((hit - armed).TotalDays, 2)
        : null;
}
