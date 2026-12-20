using Mirsaad.Domain.Incidents;

namespace Mirsaad.Domain.Correlation;

public sealed record CorrelationInput(
    HitRecord Hit,
    IReadOnlyList<HitRecord> SourceHistory,
    IReadOnlyList<HitRecord> TokenHistory,
    DateTime? ArmedAt,
    Guid? OpenIncidentId,
    bool SourceIsInternal,
    SourceContext? Source = null);
