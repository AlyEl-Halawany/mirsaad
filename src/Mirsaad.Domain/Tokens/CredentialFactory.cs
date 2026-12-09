using System.Security.Cryptography;
using System.Text;

namespace Mirsaad.Domain.Tokens;

/// <summary>
/// Builds plausible credentials for each supported kind. Each one carries the token tag in the
/// place a human or a scanner would look: the AWS key id, the database user name, the bearer
/// token prefix, the document id. SSH keys are the exception and are recognised by fingerprint.
/// </summary>
public sealed class CredentialFactory
{
    private const string Upper = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    private const string Lower = "abcdefghijklmnopqrstuvwxyz";
    private const string Digits = "0123456789";
    private const string Base62 = Upper + Lower + Digits;
    private const string Base32 = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";

    public GeneratedCredential Generate(TokenKind kind, string pepper, Guid tokenId)
    {
        var tag = TokenTags.Create(pepper, tokenId);
        return kind switch
        {
            TokenKind.AwsAccessKey => AwsKey(tag),
            TokenKind.DatabaseCredential => DatabaseCredential(tag),
            TokenKind.ApiBearerToken => BearerToken(tag),
            TokenKind.SshPrivateKey => SshKey(tag),
            TokenKind.CanaryDocument => CanaryDocument(tag),
            TokenKind.DecoyServiceEndpoint => DecoyCredential(tag),
            _ => throw new ArgumentOutOfRangeException(nameof(kind), kind, "Unsupported token kind.")
        };
    }

    private static GeneratedCredential AwsKey(string tag)
    {
        var keyId = "AKIA" + tag;
        var secret = "wJalrXUtnFEMI/K7MDENG/bPxRfiCY" + Random(Base62, 12);
        return new GeneratedCredential(
            TokenKind.AwsAccessKey,
            tag,
            keyId,
            secret,
            FingerprintOf(keyId),
            $"aws_access_key_id = {keyId}");
    }

    private static GeneratedCredential DatabaseCredential(string tag)
    {
        var user = "svc_" + tag.ToLowerInvariant();
        var password = Random(Base62, 24);
        return new GeneratedCredential(
            TokenKind.DatabaseCredential,
            tag,
            user,
            password,
            FingerprintOf($"{user}:{password}"),
            $"postgres://{user}@reporting-ro.internal:5432/reporting");
    }

    private static GeneratedCredential BearerToken(string tag)
    {
        var token = $"mrsd_{tag}_{Random(Base62, 28)}";
        return new GeneratedCredential(
            TokenKind.ApiBearerToken,
            tag,
            $"mrsd_{tag}",
            token,
            FingerprintOf(token),
            $"Authorization: Bearer mrsd_{tag}_...");
    }

    private static GeneratedCredential SshKey(string tag)
    {
        using var rsa = RSA.Create(2048);
        var privatePem = rsa.ExportRSAPrivateKeyPem();
        var fingerprint = SshKeyMaterial.FingerprintFromPublicKey(rsa.ExportSubjectPublicKeyInfo());
        return new GeneratedCredential(
            TokenKind.SshPrivateKey,
            tag,
            fingerprint,
            privatePem,
            fingerprint,
            $"id_rsa ({fingerprint[..19]}...)");
    }

    private static GeneratedCredential CanaryDocument(string tag)
    {
        var documentId = "MRD-" + tag;
        var beacon = "/b/" + tag.ToLowerInvariant() + Random("abcdefghijklmnopqrstuvwxyz234567", 6) + ".gif";
        var content = $"""
            vendor,period,amount_egp,due
            {Random(Upper + Lower, 6)} Trading,2026-Q4,184300.00,2026-12-14
            Nile Logistics,2026-Q4,52150.00,2026-12-18
            Delta Industrial Supply,2026-Q4,98760.00,2026-12-21

            # {documentId}
            # verification image: https://mirsaad.internal{beacon}
            """;
        return new GeneratedCredential(
            TokenKind.CanaryDocument,
            tag,
            documentId,
            null,
            FingerprintOf(content),
            $"{documentId} (vendor-payments.csv)",
            beacon,
            content);
    }

    private static GeneratedCredential DecoyCredential(string tag)
    {
        var user = "deploy_" + tag.ToLowerInvariant();
        var password = "Dp" + Random(Base62, 18) + "!";
        return new GeneratedCredential(
            TokenKind.DecoyServiceEndpoint,
            tag,
            user,
            password,
            FingerprintOf($"{user}:{password}"),
            $"{user} / ••••");
    }

    private static string FingerprintOf(string value) =>
        Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(value))).ToLowerInvariant();

    private static string Random(string alphabet, int length)
    {
        var bytes = RandomNumberGenerator.GetBytes(length);
        var builder = new StringBuilder(length);
        foreach (var b in bytes)
        {
            builder.Append(alphabet[b % alphabet.Length]);
        }

        return builder.ToString();
    }
}
