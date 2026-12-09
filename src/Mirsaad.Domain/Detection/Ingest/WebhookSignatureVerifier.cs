using System.Security.Cryptography;
using System.Text;

namespace Mirsaad.Domain.Detection.Ingest;

public sealed record SignatureCheckResult(bool Valid, string? Reason)
{
    public static SignatureCheckResult Ok() => new(true, null);

    public static SignatureCheckResult Reject(string reason) => new(false, reason);
}

/// <summary>
/// Signed webhooks, the same way every other integration in the estate signs them: an HMAC over
/// "timestamp.body", compared in constant time, and refused outside a short window so a captured
/// request cannot be replayed tomorrow.
/// </summary>
public sealed class WebhookSignatureVerifier(TimeSpan tolerance)
{
    public SignatureCheckResult Verify(
        string secret,
        string? timestamp,
        string body,
        string? signature,
        DateTime now)
    {
        if (string.IsNullOrWhiteSpace(secret))
        {
            return SignatureCheckResult.Reject("the source has no signing secret configured");
        }

        if (string.IsNullOrWhiteSpace(timestamp) || string.IsNullOrWhiteSpace(signature))
        {
            return SignatureCheckResult.Reject("the request carries no signature headers");
        }

        if (!long.TryParse(timestamp, out var unix))
        {
            return SignatureCheckResult.Reject("the signature timestamp is not a unix time");
        }

        var sentAt = DateTimeOffset.FromUnixTimeSeconds(unix).UtcDateTime;
        if ((now - sentAt).Duration() > tolerance)
        {
            return SignatureCheckResult.Reject(
                $"the signature is {Math.Abs((now - sentAt).TotalMinutes):0} minutes old, outside the {tolerance.TotalMinutes:0} minute window");
        }

        var expected = Compute(secret, timestamp, body);
        var provided = signature.Trim();
        if (provided.StartsWith("sha256=", StringComparison.OrdinalIgnoreCase))
        {
            provided = provided["sha256=".Length..];
        }

        var expectedBytes = Encoding.ASCII.GetBytes(expected);
        var providedBytes = Encoding.ASCII.GetBytes(provided.ToLowerInvariant());
        var matches = expectedBytes.Length == providedBytes.Length &&
                      CryptographicOperations.FixedTimeEquals(expectedBytes, providedBytes);

        return matches
            ? SignatureCheckResult.Ok()
            : SignatureCheckResult.Reject("the signature does not match the body");
    }

    public static string Compute(string secret, string timestamp, string body)
    {
        var mac = HMACSHA256.HashData(
            Encoding.UTF8.GetBytes(secret),
            Encoding.UTF8.GetBytes(timestamp + "." + body));
        return Convert.ToHexString(mac).ToLowerInvariant();
    }
}

/// <summary>
/// Replay protection: an event id is accepted once. The guard is an interface so the web layer can
/// back it with a unique index rather than process memory.
/// </summary>
public interface IReplayGuard
{
    Task<bool> TryRegisterAsync(string key, DateTime now, CancellationToken cancellationToken = default);
}
