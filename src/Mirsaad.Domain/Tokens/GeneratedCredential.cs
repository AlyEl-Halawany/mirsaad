namespace Mirsaad.Domain.Tokens;

/// <summary>
/// The output of a generation run. <see cref="Secret"/> is handed to the operator once, when the
/// token is created, and is never persisted: only the tag and the fingerprint survive.
/// </summary>
public sealed record GeneratedCredential(
    TokenKind Kind,
    string Tag,
    string PublicIdentifier,
    string? Secret,
    string Fingerprint,
    string Display,
    string? BeaconPath = null,
    string? DocumentContent = null);
