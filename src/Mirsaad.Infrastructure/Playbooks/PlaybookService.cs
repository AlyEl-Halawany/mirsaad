using Mirsaad.Infrastructure.Data;
using Microsoft.EntityFrameworkCore;
using Mirsaad.Domain.Common;
using Mirsaad.Domain.Detection;
using Mirsaad.Domain.Identity;
using Mirsaad.Domain.Incidents;
using Mirsaad.Domain.Playbooks;
using Mirsaad.Domain.Tokens;

namespace Mirsaad.Infrastructure.Playbooks;

/// <summary>
/// Chooses the playbook that covers an incident, runs it, and handles the two decisions a person can
/// make about a waiting step. Completing a playbook contains the incident, because that is what the
/// playbook was for.
/// </summary>
public sealed class PlaybookService(
    MirsaadDbContext db,
    PlaybookExecutor executor,
    IClock clock,
    ILiveNotifier notifier)
{
    public async Task<PlaybookRun?> TryStartAsync(
        Incident incident,
        Honeytoken token,
        string sourceIp,
        CancellationToken cancellationToken = default)
    {
        var alreadyRunning = await db.PlaybookRuns.AnyAsync(r => r.IncidentId == incident.Id, cancellationToken);
        if (alreadyRunning)
        {
            return null;
        }

        var playbooks = await db.Playbooks
            .Include(p => p.Steps)
            .OrderByDescending(p => p.TriggerSeverity)
            .ToListAsync(cancellationToken);

        var playbook = playbooks.FirstOrDefault(p => p.Covers(incident.Severity, token.Kind));
        if (playbook is null)
        {
            return null;
        }

        var run = executor.Start(playbook, incident.Id, clock.UtcNow);
        db.PlaybookRuns.Add(run);

        var context = new ResponseActionContext(incident.Id, token.Id, sourceIp, "playbook");
        await executor.RunAsync(run, context, clock.UtcNow, cancellationToken);
        await db.SaveChangesAsync(cancellationToken);

        incident.AddTimeline(clock.UtcNow, "playbook", $"Playbook '{playbook.Name}' started ({run.Status.Label()}).", "playbook");
        await notifier.PublishAsync(
            new LiveEvent(
                "playbook.started",
                $"Playbook '{playbook.Name}' started",
                $"{incident.Reference} - {run.Status.Label()}",
                clock.UtcNow,
                incident.Id,
                token.Id,
                "info"),
            cancellationToken);

        return run;
    }

    public async Task<PlaybookRun> ApproveAsync(
        Guid runId,
        Operator operatorRecord,
        CancellationToken cancellationToken = default)
    {
        if (!operatorRecord.Role.CanApprove())
        {
            throw new DomainException($"An {operatorRecord.Role.Label().ToLowerInvariant()} cannot approve a response step.");
        }

        var run = await LoadRunAsync(runId, cancellationToken);
        var incident = await LoadIncidentAsync(run.IncidentId, cancellationToken);
        var (token, sourceIp) = await ResolveSubjectAsync(incident, cancellationToken);

        var context = new ResponseActionContext(incident.Id, token.Id, sourceIp, operatorRecord.DisplayName);
        await executor.ApproveAsync(run, operatorRecord.DisplayName, context, clock.UtcNow, cancellationToken);
        await db.SaveChangesAsync(cancellationToken);

        incident.AddTimeline(clock.UtcNow, "playbook", $"Approved a step; run is {run.Status.Label()}.", operatorRecord.DisplayName);
        await CompleteIfFinishedAsync(run, incident, operatorRecord.DisplayName, cancellationToken);

        return run;
    }

    public async Task<PlaybookRun> RejectAsync(
        Guid runId,
        Operator operatorRecord,
        string reason,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(reason))
        {
            throw new DomainException("A rejection needs a reason.");
        }

        var run = await LoadRunAsync(runId, cancellationToken);
        var incident = await LoadIncidentAsync(run.IncidentId, cancellationToken);

        executor.Reject(run, operatorRecord.DisplayName, reason, clock.UtcNow);
        incident.AddTimeline(clock.UtcNow, "playbook", $"Run aborted: {reason}", operatorRecord.DisplayName);
        await db.SaveChangesAsync(cancellationToken);

        await notifier.PublishAsync(
            new LiveEvent(
                "playbook.rejected",
                $"Playbook run aborted on {incident.Reference}",
                reason,
                clock.UtcNow,
                incident.Id,
                incident.PrimaryTokenId,
                "alert"),
            cancellationToken);

        return run;
    }

    private async Task CompleteIfFinishedAsync(
        PlaybookRun run,
        Incident incident,
        string actor,
        CancellationToken cancellationToken)
    {
        if (run.Status != PlaybookRunStatus.Completed)
        {
            return;
        }

        if (incident.Status is IncidentStatus.Open or IncidentStatus.Triaged)
        {
            incident.Transition(IncidentStatus.Contained, IncidentReasonCode.PlaybookContained, clock.UtcNow, actor);
            await db.SaveChangesAsync(cancellationToken);
        }

        await notifier.PublishAsync(
            new LiveEvent(
                "playbook.completed",
                $"Playbook completed on {incident.Reference}",
                "The incident is contained and the case file is ready to seal.",
                clock.UtcNow,
                incident.Id,
                incident.PrimaryTokenId,
                "info"),
            cancellationToken);
    }

    private async Task<PlaybookRun> LoadRunAsync(Guid runId, CancellationToken cancellationToken) =>
        await db.PlaybookRuns
            .Include(r => r.Steps)
            .FirstOrDefaultAsync(r => r.Id == runId, cancellationToken)
        ?? throw new DomainException("That playbook run does not exist.");

    private async Task<Incident> LoadIncidentAsync(Guid incidentId, CancellationToken cancellationToken) =>
        await db.Incidents.FirstOrDefaultAsync(i => i.Id == incidentId, cancellationToken)
        ?? throw new DomainException("That incident does not exist.");

    private async Task<(Honeytoken Token, string SourceIp)> ResolveSubjectAsync(
        Incident incident,
        CancellationToken cancellationToken)
    {
        var token = await db.Tokens.FirstAsync(t => t.Id == incident.PrimaryTokenId, cancellationToken);
        var sourceIp = await db.Hits
            .Where(h => h.IncidentId == incident.Id)
            .OrderByDescending(h => h.OccurredAt)
            .Select(h => h.SourceIp)
            .FirstOrDefaultAsync(cancellationToken);

        return (token, sourceIp ?? "unknown");
    }
}
