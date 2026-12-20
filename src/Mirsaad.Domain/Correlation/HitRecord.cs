using Mirsaad.Domain.Detection;
using Mirsaad.Domain.Incidents;

namespace Mirsaad.Domain.Correlation;

/// <summary>The minimum a correlation rule needs to know about an earlier hit.</summary>
public sealed record HitRecord(
    Guid HitId,
    Guid TokenId,
    Guid CampaignId,
    string SourceIp,
    DateTime OccurredAt,
    IncidentSeverity TokenSeverity,
    HitClassification Classification,
    string Method,
    string Path,
    string? UserAgent = null);
