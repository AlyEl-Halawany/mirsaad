namespace Mirsaad.Domain.Incidents;

public enum IncidentStatus
{
    Open = 0,
    Triaged = 1,
    Contained = 2,
    Closed = 3,
    FalsePositive = 4
}

/// <summary>
/// Every transition needs a reason. The reason is what makes a closed incident defensible six
/// months later, so the state machine refuses a move without one.
/// </summary>
public enum IncidentReasonCode
{
    ConfirmedMalicious = 1,
    ScannerNoise = 2,
    DuplicateIncident = 3,
    TestDetonation = 4,
    PlaybookContained = 5,
    ManualContainment = 6,
    ResolvedAfterReview = 7,
    TokenRetired = 8
}

public static class IncidentStatusNames
{
    public static string Label(this IncidentStatus status) => status switch
    {
        IncidentStatus.Open => "Open",
        IncidentStatus.Triaged => "Triaged",
        IncidentStatus.Contained => "Contained",
        IncidentStatus.Closed => "Closed",
        IncidentStatus.FalsePositive => "False positive",
        _ => status.ToString()
    };

    public static string Label(this IncidentReasonCode reason) => reason switch
    {
        IncidentReasonCode.ConfirmedMalicious => "Confirmed malicious",
        IncidentReasonCode.ScannerNoise => "Scanner noise",
        IncidentReasonCode.DuplicateIncident => "Duplicate of an earlier incident",
        IncidentReasonCode.TestDetonation => "Test detonation",
        IncidentReasonCode.PlaybookContained => "Contained by playbook",
        IncidentReasonCode.ManualContainment => "Contained manually",
        IncidentReasonCode.ResolvedAfterReview => "Resolved after review",
        IncidentReasonCode.TokenRetired => "Token retired",
        _ => reason.ToString()
    };
}
