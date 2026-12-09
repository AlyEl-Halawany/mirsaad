using Mirsaad.Domain.Tokens;

namespace Mirsaad.Domain.Detection.Classification;

/// <summary>
/// What a classifier is allowed to look at. Keeping this a plain record means the rules are pure
/// functions and can be tested against a table of cases.
/// </summary>
public sealed record HitSignals(
    HitSourceKind SourceKind,
    TokenKind TokenKind,
    string Method,
    string Path,
    string? UserAgent,
    string SourceIp,
    bool IsInternalSource,
    int RequestsFromSourceInWindow,
    DateTime OccurredAt)
{
    public bool IsInteractiveLogin =>
        SourceKind == HitSourceKind.DecoyEndpoint &&
        Method.Equals("POST", StringComparison.OrdinalIgnoreCase) &&
        Path.Contains("login", StringComparison.OrdinalIgnoreCase);
}
