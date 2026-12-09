using Mirsaad.Domain.Common;

namespace Mirsaad.Domain.Playbooks;

public enum PlaybookRunStatus
{
    Running = 0,
    AwaitingApproval = 1,
    Completed = 2,
    Aborted = 3,
    Failed = 4
}

public enum PlaybookStepStatus
{
    Pending = 0,
    AwaitingApproval = 1,
    Running = 2,
    Succeeded = 3,
    Failed = 4,
    Rejected = 5,
    Skipped = 6
}

public static class PlaybookStatusNames
{
    public static string Label(this PlaybookRunStatus status) => status switch
    {
        PlaybookRunStatus.Running => "Running",
        PlaybookRunStatus.AwaitingApproval => "Awaiting approval",
        PlaybookRunStatus.Completed => "Completed",
        PlaybookRunStatus.Aborted => "Aborted",
        PlaybookRunStatus.Failed => "Failed",
        _ => status.ToString()
    };

    public static string Label(this PlaybookStepStatus status) => status switch
    {
        PlaybookStepStatus.Pending => "Pending",
        PlaybookStepStatus.AwaitingApproval => "Awaiting approval",
        PlaybookStepStatus.Running => "Running",
        PlaybookStepStatus.Succeeded => "Done",
        PlaybookStepStatus.Failed => "Failed",
        PlaybookStepStatus.Rejected => "Rejected",
        PlaybookStepStatus.Skipped => "Skipped",
        _ => status.ToString()
    };
}

/// <summary>
/// One execution of a playbook against one incident. The run keeps every step's outcome so the
/// console can show what ran, what a person approved, and what was never reached.
/// </summary>
public sealed class PlaybookRun
{
    private readonly List<PlaybookStepRun> _steps = [];

    private PlaybookRun()
    {
    }

    public PlaybookRun(Guid playbookId, Guid incidentId, IEnumerable<PlaybookStepRun> steps, DateTime startedAt)
    {
        Id = Guid.NewGuid();
        PlaybookId = playbookId;
        IncidentId = incidentId;
        Status = PlaybookRunStatus.Running;
        StartedAt = startedAt;
        foreach (var step in steps.OrderBy(s => s.Position))
        {
            step.Attach(Id);
            _steps.Add(step);
        }
    }

    public Guid Id { get; private set; }

    public Guid PlaybookId { get; private set; }

    public Guid IncidentId { get; private set; }

    public PlaybookRunStatus Status { get; private set; }

    public DateTime StartedAt { get; private set; }

    public DateTime? FinishedAt { get; private set; }

    public string? AbortReason { get; private set; }

    public IReadOnlyList<PlaybookStepRun> Steps => _steps;

    public PlaybookStepRun? AwaitingStep =>
        _steps.FirstOrDefault(s => s.Status == PlaybookStepStatus.AwaitingApproval);

    public void Await(PlaybookStepRun step, DateTime at)
    {
        step.MarkAwaiting(at);
        Status = PlaybookRunStatus.AwaitingApproval;
    }

    public void Complete(DateTime at)
    {
        Status = PlaybookRunStatus.Completed;
        FinishedAt = at;
    }

    public void Abort(string reason, DateTime at)
    {
        Status = PlaybookRunStatus.Aborted;
        AbortReason = reason;
        FinishedAt = at;
        SkipRemaining();
    }

    public void Fail(string reason, DateTime at)
    {
        Status = PlaybookRunStatus.Failed;
        AbortReason = reason;
        FinishedAt = at;
        SkipRemaining();
    }

    public void Resume(DateTime at)
    {
        Status = PlaybookRunStatus.Running;
        FinishedAt = null;
    }

    private void SkipRemaining()
    {
        foreach (var step in _steps.Where(s => s.Status is PlaybookStepStatus.Pending or PlaybookStepStatus.AwaitingApproval))
        {
            step.Skip();
        }
    }
}

public sealed class PlaybookStepRun
{
    private PlaybookStepRun()
    {
    }

    public PlaybookStepRun(int position, string action, string title, bool requiresApproval)
    {
        Id = Guid.NewGuid();
        Position = position;
        Action = action;
        Title = title;
        RequiresApproval = requiresApproval;
        Status = PlaybookStepStatus.Pending;
    }

    public Guid Id { get; private set; }

    public Guid PlaybookRunId { get; private set; }

    public int Position { get; private set; }

    public string Action { get; private set; } = string.Empty;

    public string Title { get; private set; } = string.Empty;

    public bool RequiresApproval { get; private set; }

    public PlaybookStepStatus Status { get; private set; }

    public string? DecidedBy { get; private set; }

    public DateTime? DecidedAt { get; private set; }

    public string? DecisionNote { get; private set; }

    public DateTime? ExecutedAt { get; private set; }

    public string? Output { get; private set; }

    public string? Error { get; private set; }

    internal void Attach(Guid runId) => PlaybookRunId = runId;

    public void MarkAwaiting(DateTime at)
    {
        Status = PlaybookStepStatus.AwaitingApproval;
    }

    public void Approve(string actor, DateTime at)
    {
        if (Status != PlaybookStepStatus.AwaitingApproval)
        {
            throw new DomainException("Only a step that is waiting for approval can be approved.");
        }

        DecidedBy = actor;
        DecidedAt = at;
    }

    public void Reject(string actor, string reason, DateTime at)
    {
        if (Status != PlaybookStepStatus.AwaitingApproval)
        {
            throw new DomainException("Only a step that is waiting for approval can be rejected.");
        }

        DecidedBy = actor;
        DecidedAt = at;
        DecisionNote = reason;
        Status = PlaybookStepStatus.Rejected;
    }

    public void MarkRunning(DateTime at) => Status = PlaybookStepStatus.Running;

    public void Succeed(string output, DateTime at)
    {
        Status = PlaybookStepStatus.Succeeded;
        Output = output;
        ExecutedAt = at;
    }

    public void Fail(string error, DateTime at)
    {
        Status = PlaybookStepStatus.Failed;
        Error = error;
        ExecutedAt = at;
    }

    public void Skip() => Status = PlaybookStepStatus.Skipped;
}
