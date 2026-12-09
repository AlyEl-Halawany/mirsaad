using Mirsaad.Domain.Incidents;

namespace Mirsaad.Domain.Correlation;

/// <summary>
/// One rule's contribution to a decision, kept on the incident so the console can answer "why is
/// this one incident and not four?" without re-running the engine.
/// </summary>
public sealed record CorrelationFinding(
    string Rule,
    string Reason,
    double Weight,
    IncidentSeverity? EscalateTo = null,
    Guid? RelatedHitId = null);
