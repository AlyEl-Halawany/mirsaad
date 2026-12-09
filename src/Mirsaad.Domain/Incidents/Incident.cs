using Mirsaad.Domain.Common;

namespace Mirsaad.Domain.Incidents;

/// <summary>
/// A correlated set of token hits. The incident owns its lifecycle, its risk score and the
/// timeline that explains both.
/// </summary>
public sealed class Incident
{
    private readonly List<IncidentTimelineEntry> _timeline = [];

    private Incident()
    {
    }

    public Incident(
        string reference,
        string title,
        IncidentSeverity severity,
        double riskScore,
        Guid primaryTokenId,
        DateTime openedAt,
        string? summary = null)
    {
        if (string.IsNullOrWhiteSpace(reference))
        {
            throw new DomainException("An incident needs a reference.");
        }

        Id = Guid.NewGuid();
        Reference = reference.Trim();
        Title = title.Trim();
        Summary = summary;
        Severity = severity;
        RiskScore = riskScore;
        PrimaryTokenId = primaryTokenId;
        Status = IncidentStatus.Open;
        OpenedAt = openedAt;
    }

    public Guid Id { get; private set; }

    public string Reference { get; private set; } = string.Empty;

    public string Title { get; private set; } = string.Empty;

    public string? Summary { get; private set; }

    public IncidentSeverity Severity { get; private set; }

    public double RiskScore { get; private set; }

    public IncidentStatus Status { get; private set; }

    public Guid PrimaryTokenId { get; private set; }

    public int DetectionCount { get; private set; }

    public DateTime OpenedAt { get; private set; }

    public DateTime? AcknowledgedAt { get; private set; }

    public DateTime? ContainedAt { get; private set; }

    public DateTime? ClosedAt { get; private set; }

    public string? AssigneeName { get; private set; }

    public IncidentReasonCode? ClosureReason { get; private set; }

    public string? ManifestRoot { get; private set; }

    public string? ManifestSignature { get; private set; }

    public DateTime? SealedAt { get; private set; }

    public List<Correlation.CorrelationFinding> Findings { get; private set; } = [];

    public IReadOnlyCollection<IncidentTimelineEntry> Timeline => _timeline;

    public void RegisterDetection(DateTime at, string sourceIp, string classification)
    {
        DetectionCount++;
        AddTimeline(at, "detection", $"Hit from {sourceIp} classified as {classification}.");
    }

    public void Escalate(IncidentSeverity severity, double riskScore, string reason, DateTime at)
    {
        var changed = false;
        if ((int)severity > (int)Severity)
        {
            Severity = severity;
            changed = true;
        }

        if (riskScore > RiskScore)
        {
            RiskScore = riskScore;
            changed = true;
        }

        if (changed)
        {
            AddTimeline(at, "escalation", reason);
        }
    }

    public void Merge(Correlation.CorrelationFinding finding, DateTime at)
    {
        Findings.Add(finding);
        AddTimeline(at, "correlation", $"{finding.Rule}: {finding.Reason}");
    }

    public void Assign(string assignee, DateTime at)
    {
        AssigneeName = assignee;
        AddTimeline(at, "assignment", $"Assigned to {assignee}.");
    }

    public void Transition(IncidentStatus to, IncidentReasonCode reason, DateTime at, string? actor = null)
    {
        IncidentTransitions.EnsureAllowed(Status, to, reason);
        Status = to;
        ClosureReason = reason;

        switch (to)
        {
            case IncidentStatus.Triaged:
                AcknowledgedAt = at;
                break;
            case IncidentStatus.Contained:
                ContainedAt = at;
                break;
            case IncidentStatus.Closed:
            case IncidentStatus.FalsePositive:
                ClosedAt = at;
                break;
        }

        AddTimeline(at, "status", $"Moved to {to.Label()} ({reason.Label()}).", actor);
    }

    public void Seal(string manifestRoot, string manifestSignature, DateTime at)
    {
        if (SealedAt is not null)
        {
            throw new DomainException("This incident is already sealed.");
        }

        ManifestRoot = manifestRoot;
        ManifestSignature = manifestSignature;
        SealedAt = at;
        AddTimeline(at, "evidence", $"Evidence sealed at root {manifestRoot[..16]}...");
    }

    public void AddTimeline(DateTime at, string kind, string message, string? actor = null)
    {
        _timeline.Add(new IncidentTimelineEntry(Id, at, kind, message, actor));
    }
}
