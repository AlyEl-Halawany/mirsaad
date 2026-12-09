using System.Text.Json;

namespace Mirsaad.Domain.Detection.Ingest;

/// <summary>
/// A hit after normalisation and before recognition. Every ingestion path produces one of these, so
/// the pipeline downstream does not care whether the hit arrived as a webhook, a decoy request or a
/// beacon fetch.
/// </summary>
public sealed record NormalizedHit(
    HitSourceKind SourceKind,
    string? Credential,
    string? DecoySlug,
    string SourceIp,
    string? UserAgent,
    string Method,
    string Path,
    DateTime OccurredAt,
    string? ExternalEventId,
    string RawPayload,
    string Summary);

public interface IHitNormalizer
{
    string Key { get; }

    NormalizedHit? Normalize(string payload);
}

/// <summary>
/// CloudTrail-shaped events, which is what a planted AWS key produces when somebody uses it. The
/// normaliser is deliberately strict: an event with no key id is not a hit, it is noise the source
/// sent us.
/// </summary>
public sealed class AwsCloudTrailNormalizer : IHitNormalizer
{
    public string Key => "aws-cloudtrail";

    public NormalizedHit? Normalize(string payload)
    {
        using var document = JsonDocument.Parse(payload);
        var root = document.RootElement;

        var keyId = Read(root, "userIdentity", "accessKeyId") ?? Read(root, "accessKeyId");
        if (string.IsNullOrWhiteSpace(keyId))
        {
            return null;
        }

        var ip = Read(root, "sourceIPAddress") ?? "0.0.0.0";
        var agent = Read(root, "userAgent");
        var eventName = Read(root, "eventName") ?? "unknown";
        var service = Read(root, "eventSource") ?? "unknown-service";
        var occurred = DateTime.TryParse(Read(root, "eventTime"), out var parsed) ? parsed : DateTime.UtcNow;
        var eventId = Read(root, "eventID");

        return new NormalizedHit(
            HitSourceKind.Webhook,
            keyId,
            null,
            ip,
            agent,
            "POST",
            $"/{service}/{eventName}",
            occurred,
            eventId,
            payload,
            $"{eventName} on {service}");
    }

    private static string? Read(JsonElement element, params string[] path)
    {
        var current = element;
        foreach (var segment in path)
        {
            if (current.ValueKind != JsonValueKind.Object || !current.TryGetProperty(segment, out current))
            {
                return null;
            }
        }

        return current.ValueKind == JsonValueKind.String ? current.GetString() : null;
    }
}

/// <summary>
/// Anything that can put a credential in a JSON body: a password-spray report, a paste-site monitor,
/// a database audit log. The field names are the three every tool of this kind uses.
/// </summary>
public sealed class GenericCredentialNormalizer : IHitNormalizer
{
    public string Key => "generic-credential";

    public NormalizedHit? Normalize(string payload)
    {
        using var document = JsonDocument.Parse(payload);
        var root = document.RootElement;

        var credential = ReadString(root, "credential") ?? ReadString(root, "secret") ?? ReadString(root, "password");
        if (string.IsNullOrWhiteSpace(credential))
        {
            return null;
        }

        var ip = ReadString(root, "source_ip") ?? ReadString(root, "ip") ?? "0.0.0.0";
        var agent = ReadString(root, "user_agent");
        var occurred = DateTime.TryParse(ReadString(root, "occurred_at"), out var parsed) ? parsed : DateTime.UtcNow;

        return new NormalizedHit(
            HitSourceKind.Webhook,
            credential,
            null,
            ip,
            agent,
            "POST",
            ReadString(root, "path") ?? "/api/authenticate",
            occurred,
            ReadString(root, "event_id"),
            payload,
            "credential presented to an authentication surface");
    }

    private static string? ReadString(JsonElement root, string name) =>
        root.ValueKind == JsonValueKind.Object && root.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.String
            ? value.GetString()
            : null;
}
