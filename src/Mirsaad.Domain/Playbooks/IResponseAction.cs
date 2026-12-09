namespace Mirsaad.Domain.Playbooks;

/// <summary>What a response action is allowed to know about the incident it is answering.</summary>
public sealed record ResponseActionContext(
    Guid IncidentId,
    Guid TokenId,
    string SourceIp,
    string? ActorName);

public sealed record ResponseActionResult(bool Succeeded, string Output, string? Error = null)
{
    public static ResponseActionResult Ok(string output) => new(true, output);

    public static ResponseActionResult Failed(string error) => new(false, string.Empty, error);
}

/// <summary>
/// One handler per action key. Everything a playbook can do is implemented behind this interface,
/// which is what makes the destructive steps testable and keeps the executor honest about what it
/// actually changed.
/// </summary>
public interface IResponseAction
{
    string Key { get; }

    Task<ResponseActionResult> ExecuteAsync(ResponseActionContext context, CancellationToken cancellationToken = default);
}
