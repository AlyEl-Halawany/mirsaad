using Mirsaad.Domain.Incidents;

namespace Mirsaad.Domain.Correlation;

public sealed record CorrelationDecision(
    Guid? AttachToIncidentId,
    IncidentSeverity Severity,
    double RiskScore,
    IReadOnlyList<CorrelationFinding> Findings,
    string Summary)
{
    public bool OpensNewIncident => AttachToIncidentId is null;
}
