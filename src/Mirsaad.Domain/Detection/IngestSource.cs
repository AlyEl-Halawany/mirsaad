using Mirsaad.Domain.Common;

namespace Mirsaad.Domain.Detection;

/// <summary>
/// A source that is allowed to report hits: a cloud audit stream, a password-spray monitor, a
/// database log shipper. Each one signs its webhooks with its own secret.
/// </summary>
public sealed class IngestSource
{
    private IngestSource()
    {
    }

    public IngestSource(string name, string slug, string normalizerKey, string signingSecret, DateTime createdAt)
    {
        if (string.IsNullOrWhiteSpace(slug))
        {
            throw new DomainException("A source needs a slug.");
        }

        Id = Guid.NewGuid();
        Name = name.Trim();
        Slug = slug.Trim().ToLowerInvariant();
        NormalizerKey = normalizerKey.Trim().ToLowerInvariant();
        SigningSecret = signingSecret;
        CreatedAt = createdAt;
        Enabled = true;
    }

    public Guid Id { get; private set; }

    public string Name { get; private set; } = string.Empty;

    public string Slug { get; private set; } = string.Empty;

    public string NormalizerKey { get; private set; } = string.Empty;

    public string SigningSecret { get; private set; } = string.Empty;

    public bool Enabled { get; private set; }

    public DateTime CreatedAt { get; private set; }

    public DateTime? LastSeenAt { get; private set; }

    public int AcceptedCount { get; private set; }

    public int RejectedCount { get; private set; }

    public void RecordAccepted(DateTime at)
    {
        LastSeenAt = at;
        AcceptedCount++;
    }

    public void RecordRejected(DateTime at)
    {
        LastSeenAt = at;
        RejectedCount++;
    }

    /// <summary>The secret is never rendered in full: the console shows enough to tell two apart.</summary>
    public string MaskedSecret => SigningSecret.Length <= 6
        ? "••••"
        : SigningSecret[..4] + "••••" + SigningSecret[^2..];
}

/// <summary>
/// A source address the platform decided to block. The block is recorded here rather than applied to
/// a firewall, so the case file says exactly what was done and when.
/// </summary>
public sealed class BlockedSource
{
    private BlockedSource()
    {
    }

    public BlockedSource(string sourceIp, Guid incidentId, string reason, string blockedBy, DateTime blockedAt)
    {
        Id = Guid.NewGuid();
        SourceIp = sourceIp.Trim();
        IncidentId = incidentId;
        Reason = reason.Trim();
        BlockedBy = blockedBy;
        BlockedAt = blockedAt;
    }

    public Guid Id { get; private set; }

    public string SourceIp { get; private set; } = string.Empty;

    public Guid IncidentId { get; private set; }

    public string Reason { get; private set; } = string.Empty;

    public string BlockedBy { get; private set; } = string.Empty;

    public DateTime BlockedAt { get; private set; }
}

/// <summary>
/// A credential next to a detonated token that should be rotated. The playbook creates these rather
/// than rotating anything itself: a rotation is a change to a real system, and this platform does not
/// pretend to own one.
/// </summary>
public sealed class RotationTask
{
    private RotationTask()
    {
    }

    public RotationTask(Guid tokenId, Guid incidentId, string reason, DateTime createdAt)
    {
        Id = Guid.NewGuid();
        TokenId = tokenId;
        IncidentId = incidentId;
        Reason = reason;
        CreatedAt = createdAt;
        Status = RotationStatus.Open;
    }

    public Guid Id { get; private set; }

    public Guid TokenId { get; private set; }

    public Guid IncidentId { get; private set; }

    public string Reason { get; private set; } = string.Empty;

    public RotationStatus Status { get; private set; }

    public DateTime CreatedAt { get; private set; }

    public DateTime? CompletedAt { get; private set; }

    public void Complete(DateTime at)
    {
        Status = RotationStatus.Done;
        CompletedAt = at;
    }
}

public enum RotationStatus
{
    Open = 0,
    Done = 1
}
