using System.Text.RegularExpressions;

namespace Mirsaad.Domain.Tokens;

public sealed record TokenMatch(Guid TokenId, TokenKind Kind, string MatchedForm, string Candidate);

public interface ITokenLookup
{
    Task<Guid?> FindByTagAsync(string tag, CancellationToken cancellationToken = default);

    Task<Guid?> FindByFingerprintAsync(string fingerprint, CancellationToken cancellationToken = default);
}

/// <summary>
/// Turns a candidate secret found anywhere, in a webhook payload, a request header or a document,
/// back into the token that owns it. Patterns are ordered most specific first so a bearer token is
/// not mistaken for a database user name.
/// </summary>
public sealed partial class CredentialRecognizer(ITokenLookup lookup)
{
    private static readonly (TokenKind Kind, Regex Pattern, string Form)[] TagPatterns =
    [
        (TokenKind.ApiBearerToken, BearerPattern(), "bearer token"),
        (TokenKind.AwsAccessKey, AwsPattern(), "AWS key id"),
        (TokenKind.CanaryDocument, DocumentPattern(), "canary document id"),
        (TokenKind.DatabaseCredential, DatabaseUserPattern(), "database user name"),
        (TokenKind.DecoyServiceEndpoint, DecoyUserPattern(), "decoy service user name")
    ];

    public async Task<TokenMatch?> RecognizeAsync(string? candidate, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(candidate))
        {
            return null;
        }

        var value = candidate.Trim();

        foreach (var (kind, pattern, form) in TagPatterns)
        {
            var match = pattern.Match(value);
            if (!match.Success)
            {
                continue;
            }

            var tokenId = await lookup.FindByTagAsync(TokenTags.Normalise(match.Groups[1].Value), cancellationToken);
            if (tokenId is not null)
            {
                return new TokenMatch(tokenId.Value, kind, form, value);
            }
        }

        if (value.Contains("PRIVATE KEY", StringComparison.Ordinal))
        {
            var fingerprint = TryFingerprintPrivateKey(value);
            if (fingerprint is not null)
            {
                var tokenId = await lookup.FindByFingerprintAsync(fingerprint, cancellationToken);
                if (tokenId is not null)
                {
                    return new TokenMatch(tokenId.Value, TokenKind.SshPrivateKey, "SSH fingerprint", value);
                }
            }
        }

        return null;
    }

    private static string? TryFingerprintPrivateKey(string pem)
    {
        try
        {
            return SshKeyMaterial.FingerprintFromPrivateKeyPem(pem);
        }
        catch (Exception)
        {
            // A blob that claims to be a key but does not parse is not one of ours.
            return null;
        }
    }

    [GeneratedRegex(@"mrsd_([A-Z2-9]{10})_[A-Za-z0-9]{8,}", RegexOptions.CultureInvariant)]
    private static partial Regex BearerPattern();

    [GeneratedRegex(@"AKIA([A-Z2-9]{10})\b", RegexOptions.CultureInvariant)]
    private static partial Regex AwsPattern();

    [GeneratedRegex(@"MRD-([A-Z2-9]{10})\b", RegexOptions.CultureInvariant)]
    private static partial Regex DocumentPattern();

    [GeneratedRegex(@"\bsvc_([a-z2-9]{10})\b", RegexOptions.CultureInvariant)]
    private static partial Regex DatabaseUserPattern();

    [GeneratedRegex(@"\bdeploy_([a-z2-9]{10})\b", RegexOptions.CultureInvariant)]
    private static partial Regex DecoyUserPattern();
}
