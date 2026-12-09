using Mirsaad.Domain.Common;
using Mirsaad.Domain.Identity;
using Mirsaad.Domain.Incidents;
using Mirsaad.Domain.Tokens;

namespace Mirsaad.Domain.Playbooks;

/// <summary>
/// A response playbook: an ordered list of actions, some of which run themselves and some of which
/// wait for a person. The playbook decides which is which, so the approval gate is a property of
/// the response, not of the code that happens to call it.
/// </summary>
public sealed class Playbook
{
    private readonly List<PlaybookStep> _steps = [];

    private Playbook()
    {
    }

    public Playbook(
        string slug,
        string name,
        string description,
        IncidentSeverity triggerSeverity,
        IEnumerable<PlaybookStep> steps,
        IEnumerable<TokenKind>? appliesTo = null,
        int version = 1)
    {
        if (string.IsNullOrWhiteSpace(slug))
        {
            throw new DomainException("A playbook needs a slug.");
        }

        var ordered = steps.OrderBy(s => s.Position).ToList();
        if (ordered.Count == 0)
        {
            throw new DomainException("A playbook needs at least one step.");
        }

        Id = Guid.NewGuid();
        Slug = slug.Trim().ToLowerInvariant();
        Name = name.Trim();
        Description = description.Trim();
        TriggerSeverity = triggerSeverity;
        Version = version;
        AppliesTo = appliesTo?.Distinct().ToList() ?? [];

        foreach (var step in ordered)
        {
            step.Attach(Id);
            _steps.Add(step);
        }
    }

    public Guid Id { get; private set; }

    public string Slug { get; private set; } = string.Empty;

    public string Name { get; private set; } = string.Empty;

    public string Description { get; private set; } = string.Empty;

    public IncidentSeverity TriggerSeverity { get; private set; }

    public int Version { get; private set; }

    public List<TokenKind> AppliesTo { get; private set; } = [];

    public IReadOnlyList<PlaybookStep> Steps => _steps;

    /// <summary>A playbook runs when the incident is at or above its trigger and the token kind is in scope.</summary>
    public bool Covers(IncidentSeverity severity, TokenKind kind) =>
        (int)severity >= (int)TriggerSeverity &&
        (AppliesTo.Count == 0 || AppliesTo.Contains(kind));
}

public sealed class PlaybookStep
{
    private PlaybookStep()
    {
    }

    public PlaybookStep(
        int position,
        string action,
        string title,
        bool requiresApproval = false,
        OperatorRole? approverRole = null,
        string? description = null)
    {
        if (requiresApproval && approverRole is null)
        {
            throw new DomainException($"Step '{title}' requires approval but names no approver role.");
        }

        Id = Guid.NewGuid();
        Position = position;
        Action = action.Trim();
        Title = title.Trim();
        RequiresApproval = requiresApproval;
        ApproverRole = approverRole;
        Description = description;
    }

    public Guid Id { get; private set; }

    public Guid PlaybookId { get; private set; }

    public int Position { get; private set; }

    public string Action { get; private set; } = string.Empty;

    public string Title { get; private set; } = string.Empty;

    public string? Description { get; private set; }

    public bool RequiresApproval { get; private set; }

    public OperatorRole? ApproverRole { get; private set; }

    internal void Attach(Guid playbookId) => PlaybookId = playbookId;
}
