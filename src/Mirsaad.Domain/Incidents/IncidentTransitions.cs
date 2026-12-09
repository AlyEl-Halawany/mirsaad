using Mirsaad.Domain.Common;

namespace Mirsaad.Domain.Incidents;

public sealed record IncidentTransition(IncidentStatus From, IncidentStatus To, IReadOnlySet<IncidentReasonCode> Reasons);

/// <summary>
/// The incident lifecycle, written down once. Open goes to triage, containment or false positive;
/// nothing leaves a closed or false-positive incident, because the record is what an auditor reads.
/// </summary>
public static class IncidentTransitions
{
    private static readonly IncidentTransition[] Transitions =
    [
        new(IncidentStatus.Open, IncidentStatus.Triaged, Set(IncidentReasonCode.ConfirmedMalicious)),
        new(IncidentStatus.Open, IncidentStatus.Contained, Set(IncidentReasonCode.ManualContainment, IncidentReasonCode.PlaybookContained)),
        new(IncidentStatus.Open, IncidentStatus.FalsePositive, Set(IncidentReasonCode.ScannerNoise, IncidentReasonCode.DuplicateIncident, IncidentReasonCode.TestDetonation)),
        new(IncidentStatus.Triaged, IncidentStatus.Contained, Set(IncidentReasonCode.ManualContainment, IncidentReasonCode.PlaybookContained)),
        new(IncidentStatus.Triaged, IncidentStatus.Closed, Set(IncidentReasonCode.ResolvedAfterReview, IncidentReasonCode.TokenRetired)),
        new(IncidentStatus.Triaged, IncidentStatus.FalsePositive, Set(IncidentReasonCode.ScannerNoise, IncidentReasonCode.DuplicateIncident)),
        new(IncidentStatus.Contained, IncidentStatus.Closed, Set(IncidentReasonCode.ResolvedAfterReview, IncidentReasonCode.TokenRetired))
    ];

    public static IReadOnlyList<IncidentTransition> All => Transitions;

    public static void EnsureAllowed(IncidentStatus from, IncidentStatus to, IncidentReasonCode reason)
    {
        var transition = Transitions.FirstOrDefault(t => t.From == from && t.To == to);
        if (transition is null)
        {
            throw new DomainException($"An incident cannot move from {from} to {to}.");
        }

        if (!transition.Reasons.Contains(reason))
        {
            throw new DomainException($"The reason '{reason}' does not justify moving an incident from {from} to {to}.");
        }
    }

    public static IReadOnlyList<IncidentStatus> NextStates(IncidentStatus from) =>
        Transitions.Where(t => t.From == from).Select(t => t.To).ToList();

    private static IReadOnlySet<IncidentReasonCode> Set(params IncidentReasonCode[] reasons) => reasons.ToHashSet();
}
