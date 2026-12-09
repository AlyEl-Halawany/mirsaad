using Mirsaad.Domain.Common;

namespace Mirsaad.Domain.Playbooks;

/// <summary>
/// Runs a playbook step by step. Automatic steps execute immediately; a step that needs approval
/// stops the run and leaves it in AwaitingApproval until a responder decides. A rejection aborts the
/// run and skips the rest rather than quietly carrying on with the remaining steps.
/// </summary>
public sealed class PlaybookExecutor
{
    private readonly Dictionary<string, IResponseAction> _actions;

    public PlaybookExecutor(IEnumerable<IResponseAction> actions)
    {
        _actions = actions.ToDictionary(a => a.Key, StringComparer.OrdinalIgnoreCase);
    }

    public PlaybookRun Start(Playbook playbook, Guid incidentId, DateTime at)
    {
        var steps = playbook.Steps.Select(s =>
            new PlaybookStepRun(s.Position, s.Action, s.Title, s.RequiresApproval));
        return new PlaybookRun(playbook.Id, incidentId, steps, at);
    }

    public async Task<PlaybookRun> RunAsync(
        PlaybookRun run,
        ResponseActionContext context,
        DateTime at,
        CancellationToken cancellationToken = default)
    {
        if (run.Status is PlaybookRunStatus.Completed or PlaybookRunStatus.Aborted or PlaybookRunStatus.Failed)
        {
            throw new DomainException($"A {run.Status} run cannot be resumed.");
        }

        run.Resume(at);

        foreach (var step in run.Steps.Where(s => s.Status == PlaybookStepStatus.Pending).OrderBy(s => s.Position))
        {
            if (step.RequiresApproval)
            {
                run.Await(step, at);
                return run;
            }

            await ExecuteAsync(run, step, context, at, cancellationToken);
            if (run.Status == PlaybookRunStatus.Failed)
            {
                return run;
            }
        }

        run.Complete(at);
        return run;
    }

    public async Task<PlaybookRun> ApproveAsync(
        PlaybookRun run,
        string actor,
        ResponseActionContext context,
        DateTime at,
        CancellationToken cancellationToken = default)
    {
        var step = run.AwaitingStep
            ?? throw new DomainException("This run is not waiting for an approval.");

        step.Approve(actor, at);
        await ExecuteAsync(run, step, context, at, cancellationToken);

        if (run.Status == PlaybookRunStatus.Failed)
        {
            return run;
        }

        return await RunAsync(run, context, at, cancellationToken);
    }

    public PlaybookRun Reject(PlaybookRun run, string actor, string reason, DateTime at)
    {
        var step = run.AwaitingStep
            ?? throw new DomainException("This run is not waiting for an approval.");

        step.Reject(actor, reason, at);
        run.Abort($"{actor} rejected '{step.Title}': {reason}", at);
        return run;
    }

    private async Task ExecuteAsync(
        PlaybookRun run,
        PlaybookStepRun step,
        ResponseActionContext context,
        DateTime at,
        CancellationToken cancellationToken)
    {
        if (!_actions.TryGetValue(step.Action, out var action))
        {
            step.Fail($"No handler is registered for action '{step.Action}'.", at);
            run.Fail($"Step '{step.Title}' has no handler.", at);
            return;
        }

        step.MarkRunning(at);

        try
        {
            var result = await action.ExecuteAsync(context, cancellationToken);
            if (result.Succeeded)
            {
                step.Succeed(result.Output, at);
                return;
            }

            step.Fail(result.Error ?? "The action reported failure without a reason.", at);
            run.Fail($"Step '{step.Title}' failed.", at);
        }
        catch (Exception ex)
        {
            step.Fail(ex.Message, at);
            run.Fail($"Step '{step.Title}' threw: {ex.Message}", at);
        }
    }
}
