using Mirsaad.Domain.Common;

namespace Mirsaad.Domain.Detection;

/// <summary>
/// One observed use of a token. A hit is immutable once written: it is evidence, so it carries the
/// payload that produced it and the rules that classified it.
/// </summary>
public sealed class Hit
{
    private Hit()
    {
    }

    public Hit(
        Guid tokenId,
        HitSourceKind sourceKind,
        DateTime occurredAt,
        DateTime receivedAt,
        string sourceIp,
        string? userAgent,
        string method,
        string path,
        HitClassification classification,
        double confidence,
        IEnumerable<string> reasons,
        string dedupeKey,
        string rawPayload,
        Guid? sourceId = null)
    {
        Id = Guid.NewGuid();
        TokenId = tokenId;
        SourceKind = sourceKind;
        SourceId = sourceId;
        OccurredAt = occurredAt;
        ReceivedAt = receivedAt;
        SourceIp = sourceIp;
        UserAgent = userAgent;
        Method = method;
        Path = path;
        Classification = classification;
        Confidence = Math.Clamp(confidence, 0, 1);
        ClassificationReasons = reasons.ToList();
        DedupeKey = dedupeKey;
        RawPayload = rawPayload;
    }

    public Guid Id { get; private set; }

    public Guid TokenId { get; private set; }

    public Guid? SourceId { get; private set; }

    public Guid? IncidentId { get; private set; }

    public HitSourceKind SourceKind { get; private set; }

    public DateTime OccurredAt { get; private set; }

    public DateTime ReceivedAt { get; private set; }

    public string SourceIp { get; private set; } = string.Empty;

    public string? UserAgent { get; private set; }

    public string Method { get; private set; } = "GET";

    public string Path { get; private set; } = "/";

    public HitClassification Classification { get; private set; }

    public double Confidence { get; private set; }

    public List<string> ClassificationReasons { get; private set; } = [];

    public string DedupeKey { get; private set; } = string.Empty;

    public string RawPayload { get; private set; } = "{}";

    public void AttachToIncident(Guid incidentId) => IncidentId = incidentId;

    public string? UserAgentShort => UserAgent is { Length: > 60 } ua ? ua[..60] + "..." : UserAgent;
}
