namespace Mirsaad.Domain.Incidents;

public sealed class IncidentTimelineEntry
{
    private IncidentTimelineEntry()
    {
    }

    public IncidentTimelineEntry(Guid incidentId, DateTime at, string kind, string message, string? actor = null)
    {
        Id = Guid.NewGuid();
        IncidentId = incidentId;
        At = at;
        Kind = kind;
        Message = message;
        Actor = actor;
    }

    public Guid Id { get; private set; }

    public Guid IncidentId { get; private set; }

    public DateTime At { get; private set; }

    public string Kind { get; private set; } = "note";

    public string Message { get; private set; } = string.Empty;

    public string? Actor { get; private set; }
}
