using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Mirsaad.Domain.Common;
using Mirsaad.Domain.Detection.Ingest;
using Mirsaad.Infrastructure.Configuration;
using Mirsaad.Infrastructure.Data;
using Mirsaad.Infrastructure.Detection;

namespace Mirsaad.Web.Endpoints;

/// <summary>
/// The signed webhook every external detector posts to. Signature first, replay second, payload
/// third: nothing reaches the pipeline before the request has proved where it came from.
/// </summary>
public static class IngestionEndpoints
{
    public static void MapIngestionEndpoints(this WebApplication app)
    {
        app.MapPost("/api/ingest/{slug}", IngestAsync);
    }

    private static async Task<IResult> IngestAsync(
        string slug,
        HttpRequest request,
        MirsaadDbContext db,
        HitIngestionService ingestion,
        IEnumerable<IHitNormalizer> normalizers,
        IReplayGuard replayGuard,
        MirsaadOptions options,
        IClock clock)
    {
        var source = await db.Sources.FirstOrDefaultAsync(s => s.Slug == slug);
        if (source is null || !source.Enabled)
        {
            return Results.NotFound(new { error = "unknown or disabled source" });
        }

        using var reader = new StreamReader(request.Body, Encoding.UTF8);
        var body = await reader.ReadToEndAsync();

        var verifier = new WebhookSignatureVerifier(TimeSpan.FromMinutes(options.WebhookToleranceMinutes));
        var check = verifier.Verify(
            source.SigningSecret,
            request.Headers["X-Mirsaad-Timestamp"].FirstOrDefault(),
            body,
            request.Headers["X-Mirsaad-Signature"].FirstOrDefault(),
            clock.UtcNow);

        if (!check.Valid)
        {
            source.RecordRejected(clock.UtcNow);
            await db.SaveChangesAsync();
            return Results.Json(new { error = check.Reason }, statusCode: StatusCodes.Status401Unauthorized);
        }

        var normalizer = normalizers.FirstOrDefault(n => n.Key == source.NormalizerKey);
        if (normalizer is null)
        {
            return Results.Json(new { error = $"no normaliser named '{source.NormalizerKey}'" }, statusCode: StatusCodes.Status500InternalServerError);
        }

        NormalizedHit? hit;
        try
        {
            hit = normalizer.Normalize(body);
        }
        catch (JsonException ex)
        {
            source.RecordRejected(clock.UtcNow);
            await db.SaveChangesAsync();
            return Results.BadRequest(new { error = $"the body is not valid JSON: {ex.Message}" });
        }

        if (hit is null)
        {
            source.RecordRejected(clock.UtcNow);
            await db.SaveChangesAsync();
            return Results.BadRequest(new { error = "the payload carried no credential to recognise" });
        }

        var replayKey = $"{source.Slug}:{hit.ExternalEventId ?? Hash(body)}";
        if (!await replayGuard.TryRegisterAsync(replayKey, clock.UtcNow))
        {
            source.RecordRejected(clock.UtcNow);
            await db.SaveChangesAsync();
            return Results.Conflict(new { error = "this event id has already been accepted" });
        }

        var outcome = await ingestion.IngestAsync(hit, source.Id);
        if (outcome.Accepted)
        {
            source.RecordAccepted(clock.UtcNow);
        }
        else
        {
            source.RecordRejected(clock.UtcNow);
        }

        await db.SaveChangesAsync();

        return Results.Json(new
        {
            accepted = outcome.Accepted,
            reason = outcome.Reason,
            hitId = outcome.HitId,
            incident = outcome.IncidentReference,
            severity = outcome.Severity
        });
    }

    private static string Hash(string body) =>
        Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(body)))[..32].ToLowerInvariant();
}
