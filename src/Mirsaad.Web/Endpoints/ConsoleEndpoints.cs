using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Mirsaad.Domain.Common;
using Mirsaad.Domain.Detection;
using Mirsaad.Domain.Detection.Ingest;
using Mirsaad.Domain.Identity;
using Mirsaad.Domain.Incidents;
using Mirsaad.Domain.Tokens;
using Mirsaad.Infrastructure.Data;
using Mirsaad.Infrastructure.Detection;
using Mirsaad.Infrastructure.Evidence;
using Mirsaad.Infrastructure.Playbooks;
using Mirsaad.Web.Infrastructure;

namespace Mirsaad.Web.Endpoints;

public sealed record TransitionRequest(string Status, string Reason);

public sealed record RejectRequest(string Reason);

public sealed record CreateTokenRequest(Guid CampaignId, Guid AssetId, string Kind, string Label, string Severity, string? Placement);

/// <summary>
/// The mutating actions the console can take. Each one requires a signed-in operator and returns a
/// small JSON body the page uses to update itself; nothing here writes outside this platform.
/// </summary>
public static class ConsoleEndpoints
{
    private static readonly string[] SimulatedSources =
    [
        "203.0.113.47", "198.51.100.23", "192.0.2.77", "45.83.12.9", "185.220.101.34"
    ];

    private static readonly string[] SimulatedAgents =
    [
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/121.0 Safari/537.36",
        "python-requests/2.31.0",
        "curl/8.4.0",
        "Boto3/1.34.0 Python/3.11.4"
    ];

    public static void MapConsoleEndpoints(this WebApplication app)
    {
        app.MapPost("/api/detonate/{tokenId:guid}", DetonateAsync).RequireAuthorization("Operator");
        app.MapPost("/api/incidents/{id:guid}/transition", TransitionAsync).RequireAuthorization("Responder");
        app.MapPost("/api/incidents/{id:guid}/seal", SealAsync).RequireAuthorization("Operator");
        app.MapGet("/api/incidents/{id:guid}/bundle", BundleAsync).RequireAuthorization("Operator");
        app.MapPost("/api/incidents/{id:guid}/evidence/verify", VerifyEvidenceAsync).RequireAuthorization("Operator");
        app.MapPost("/api/playbook-runs/{id:guid}/approve", ApproveAsync).RequireAuthorization("Responder");
        app.MapPost("/api/playbook-runs/{id:guid}/reject", RejectAsync).RequireAuthorization("Responder");
        app.MapPost("/api/tokens", CreateTokenAsync).RequireAuthorization("Admin");
    }

    private static async Task<IResult> DetonateAsync(
        Guid tokenId,
        MirsaadDbContext db,
        HitIngestionService ingestion,
        IngestionRateLimiter limiter,
        MirsaadOptionsAccessor options,
        OperatorSession session,
        IClock clock)
    {
        var token = await db.Tokens.FirstOrDefaultAsync(t => t.Id == tokenId);
        if (token is null)
        {
            return Results.NotFound(new { error = "no such token" });
        }

        if (!limiter.TryTake(tokenId, clock.UtcNow, TimeSpan.FromSeconds(options.DetonationCooldownSeconds)))
        {
            return Results.Json(
                new { accepted = false, reason = "that token was detonated moments ago; wait a few seconds" },
                statusCode: StatusCodes.Status429TooManyRequests);
        }

        var ip = SimulatedSources[Random.Shared.Next(SimulatedSources.Length)];
        var agent = SimulatedAgents[Random.Shared.Next(SimulatedAgents.Length)];
        var payload = JsonSerializer.Serialize(new
        {
            @event = "simulation.detonation",
            token = token.Tag,
            requested_by = session.DisplayName,
            at = clock.UtcNow.ToString("O"),
            source_ip = ip
        });

        var normalized = new NormalizedHit(
            HitSourceKind.Simulation,
            null,
            token.Tag.ToLowerInvariant(),
            ip,
            agent,
            "GET",
            $"/simulate/{token.Tag.ToLowerInvariant()}",
            clock.UtcNow,
            Guid.NewGuid().ToString("N"),
            payload,
            "test detonation from the console");

        var outcome = await ingestion.IngestAsync(normalized);
        return Results.Json(new
        {
            accepted = outcome.Accepted,
            reason = outcome.Reason,
            incident = outcome.IncidentReference,
            severity = outcome.Severity
        });
    }

    private static async Task<IResult> TransitionAsync(
        Guid id,
        TransitionRequest request,
        MirsaadDbContext db,
        OperatorSession session,
        CaseSealer sealer,
        IClock clock)
    {
        var incident = await db.Incidents.FirstOrDefaultAsync(i => i.Id == id);
        if (incident is null)
        {
            return Results.NotFound(new { error = "no such incident" });
        }

        if (!Enum.TryParse<IncidentStatus>(request.Status, true, out var status))
        {
            return Results.BadRequest(new { error = $"'{request.Status}' is not an incident status" });
        }

        if (!Enum.TryParse<IncidentReasonCode>(request.Reason, true, out var reason))
        {
            return Results.BadRequest(new { error = $"'{request.Reason}' is not a reason code" });
        }

        try
        {
            incident.Transition(status, reason, clock.UtcNow, session.DisplayName);
        }
        catch (DomainException ex)
        {
            return Results.BadRequest(new { error = ex.Message });
        }

        await db.SaveChangesAsync();

        if (status is IncidentStatus.Contained or IncidentStatus.Closed or IncidentStatus.FalsePositive)
        {
            try
            {
                await sealer.SealAsync(incident);
            }
            catch (DomainException)
            {
                // Nothing to seal yet; the incident still moves.
            }
        }

        return Results.Json(new { status = incident.Status.ToString(), reason = incident.ClosureReason?.ToString() });
    }

    private static async Task<IResult> SealAsync(Guid id, MirsaadDbContext db, CaseSealer sealer)
    {
        var incident = await db.Incidents.FirstOrDefaultAsync(i => i.Id == id);
        if (incident is null)
        {
            return Results.NotFound(new { error = "no such incident" });
        }

        try
        {
            var root = await sealer.SealAsync(incident);
            return Results.Json(new { manifestRoot = root, sealedAt = incident.SealedAt });
        }
        catch (DomainException ex)
        {
            return Results.BadRequest(new { error = ex.Message });
        }
    }

    /// <summary>
    /// Re-derives the seal from the rows that exist now. This is the call a responder makes when a
    /// case is questioned, and it answers with which record changed rather than only that something did.
    /// </summary>
    private static async Task<IResult> VerifyEvidenceAsync(Guid id, MirsaadDbContext db, CaseSealer sealer)
    {
        var incident = await db.Incidents.FirstOrDefaultAsync(i => i.Id == id);
        if (incident is null)
        {
            return Results.NotFound(new { error = "no such incident" });
        }

        var verification = await sealer.VerifyAsync(incident);

        return Results.Json(new
        {
            verdict = verification.Verdict.ToString(),
            intact = verification.Intact,
            summary = verification.Summary,
            problems = verification.Problems,
            sealedRecords = verification.SealedLeafCount,
            currentRecords = verification.CurrentLeafCount,
            verifiedPositions = verification.VerifiedPositions,
            divergentPositions = verification.DivergentPositions,
            caseMetadataIntact = verification.CaseMetadataIntact
        });
    }

    private static async Task<IResult> BundleAsync(Guid id, MirsaadDbContext db, CaseSealer sealer)
    {
        var incident = await db.Incidents.FirstOrDefaultAsync(i => i.Id == id);
        if (incident is null)
        {
            return Results.NotFound(new { error = "no such incident" });
        }

        var bundle = await sealer.BuildBundleAsync(incident);
        return Results.File(
            System.Text.Encoding.UTF8.GetBytes(bundle.ToJson()),
            "application/json",
            $"{incident.Reference}-case-bundle.json");
    }

    private static async Task<IResult> ApproveAsync(
        Guid id,
        MirsaadDbContext db,
        PlaybookService playbooks,
        OperatorSession session)
    {
        var operatorRecord = await session.CurrentAsync();
        if (operatorRecord is null)
        {
            return Results.Unauthorized();
        }

        try
        {
            var run = await playbooks.ApproveAsync(id, operatorRecord);
            return Results.Json(new
            {
                status = run.Status.ToString(),
                steps = run.Steps.Select(s => new { title = s.Title, status = s.Status.ToString(), output = s.Output })
            });
        }
        catch (DomainException ex)
        {
            return Results.BadRequest(new { error = ex.Message });
        }
    }

    private static async Task<IResult> RejectAsync(
        Guid id,
        RejectRequest request,
        PlaybookService playbooks,
        OperatorSession session)
    {
        var operatorRecord = await session.CurrentAsync();
        if (operatorRecord is null)
        {
            return Results.Unauthorized();
        }

        try
        {
            var run = await playbooks.RejectAsync(id, operatorRecord, request.Reason);
            return Results.Json(new { status = run.Status.ToString(), reason = run.AbortReason });
        }
        catch (DomainException ex)
        {
            return Results.BadRequest(new { error = ex.Message });
        }
    }

    private static async Task<IResult> CreateTokenAsync(
        CreateTokenRequest request,
        MirsaadDbContext db,
        CredentialFactory credentials,
        MirsaadOptionsAccessor options,
        IClock clock)
    {
        if (!Enum.TryParse<TokenKind>(request.Kind, true, out var kind))
        {
            return Results.BadRequest(new { error = $"'{request.Kind}' is not a token kind" });
        }

        if (!Enum.TryParse<IncidentSeverity>(request.Severity, true, out var severity))
        {
            return Results.BadRequest(new { error = $"'{request.Severity}' is not a severity" });
        }

        var campaign = await db.Campaigns.FirstOrDefaultAsync(c => c.Id == request.CampaignId);
        var asset = await db.Assets.FirstOrDefaultAsync(a => a.Id == request.AssetId);
        if (campaign is null || asset is null)
        {
            return Results.BadRequest(new { error = "campaign and asset must both exist" });
        }

        var tokenId = Guid.NewGuid();
        var credential = credentials.Generate(kind, options.TokenPepper, tokenId);
        var token = new Honeytoken(campaign.Id, asset.Id, kind, request.Label, credential, severity, request.Placement, createdAt: clock.UtcNow);
        token.Arm(clock.UtcNow);
        db.Tokens.Add(token);
        await db.SaveChangesAsync();

        return Results.Json(new
        {
            id = token.Id,
            tag = token.Tag,
            kind = token.Kind.ToString(),
            publicIdentifier = credential.PublicIdentifier,
            secret = credential.Secret,
            display = credential.Display,
            beaconPath = credential.BeaconPath,
            fingerprint = credential.Fingerprint
        });
    }
}

/// <summary>The few option values the endpoints need, without pulling the whole options object in.</summary>
public sealed class MirsaadOptionsAccessor
{
    public MirsaadOptionsAccessor(Mirsaad.Infrastructure.Configuration.MirsaadOptions options)
    {
        TokenPepper = options.TokenPepper;
        DetonationCooldownSeconds = options.DetonationCooldownSeconds;
    }

    public string TokenPepper { get; }

    public int DetonationCooldownSeconds { get; }
}
