using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Mirsaad.Domain.Detection;
using Mirsaad.Domain.Detection.Ingest;
using Mirsaad.Domain.Incidents;
using Mirsaad.Domain.Tokens;
using Mirsaad.Infrastructure.Composition;
using Mirsaad.Infrastructure.Evidence;
using Mirsaad.Infrastructure.Time;

namespace Mirsaad.Infrastructure.Seeding;

/// <summary>
/// Two weeks of history, replayed through the real pipeline. Six stories, one per incident shape the
/// console has to handle: a cross-campaign intrusion waiting on a responder, an insider contained and
/// sealed, a canary document opened and closed, scanner noise closed as a false positive, a single
/// paste-site report still untriaged, and an internal hit triaged by an analyst.
/// </summary>
public sealed partial class DemoDataSeeder
{
    private async Task SeedStoryAsync(
        MirsaadPipeline pipeline,
        StoryClock storyClock,
        Dictionary<string, IngestSource> sources,
        CancellationToken cancellationToken)
    {
        var now = storyClock.UtcNow;
        var cloudTrail = sources["cloudtrail-prod"];
        var pasteMonitor = sources["paste-monitor"];
        var dbAudit = sources["db-audit"];

        // Story A: an external host works a stolen deploy key, then moves across campaigns.
        var a1 = now.AddDays(-3).AddHours(-4);
        var first = await FireWebhookAsync(pipeline, storyClock, "Read-only reporting key", cloudTrail, a1,
            "203.0.113.47", "Boto3/1.34.0 Python/3.11.4 Linux/6.1", "/sts/GetCallerIdentity", "evt-a1", cancellationToken);
        await FireWebhookAsync(pipeline, storyClock, "Read-only reporting key", cloudTrail, a1.AddMinutes(3),
            "203.0.113.47", "Boto3/1.34.0 Python/3.11.4 Linux/6.1", "/s3/ListBuckets", "evt-a2", cancellationToken);
        await FireWebhookAsync(pipeline, storyClock, "Package registry token", pasteMonitor, a1.AddMinutes(8),
            "203.0.113.47", "curl/8.4.0", "/api/v1/packages", "evt-a3", cancellationToken);
        await FireWebhookAsync(pipeline, storyClock, "Settlement reporting reader", dbAudit, now.AddDays(-2).AddHours(-1),
            "203.0.113.47", "psql/16.1", "/reporting/settlements", "evt-a4", cancellationToken);

        // Story B: an insider reads the reporting database three times in twenty minutes.
        var b1 = now.AddDays(-6).AddHours(-3);
        var insiderFirst = await FireWebhookAsync(pipeline, storyClock, "Reporting read-only user", dbAudit, b1,
            "10.4.12.88", "DBeaver/23.3.0", "/reporting/settlements", "evt-b1", cancellationToken);
        await FireWebhookAsync(pipeline, storyClock, "Reporting read-only user", dbAudit, b1.AddMinutes(7),
            "10.4.12.88", "DBeaver/23.3.0", "/reporting/vendor_payments", "evt-b2", cancellationToken);
        await FireWebhookAsync(pipeline, storyClock, "Reporting read-only user", dbAudit, b1.AddMinutes(14),
            "10.4.12.88", "DBeaver/23.3.0", "/reporting/payroll", "evt-b3", cancellationToken);

        // Story C: a canary spreadsheet was opened somewhere outside the estate.
        var c1 = now.AddDays(-8).AddHours(-5);
        await FireBeaconAsync(pipeline, storyClock, "FY26 vendor payments spreadsheet", c1,
            "198.51.100.23", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Excel/16.0",
            "https://mail.vendor-mail.internal/inbox", cancellationToken);

        // Story D: a scanner found the decoy console and probed it.
        await FireDecoyAsync(pipeline, storyClock, "Jump host console login", now.AddDays(-10).AddHours(-6),
            "192.0.2.77", "masscan/1.3", "GET", "/d/" + TagOf("Jump host console login"), cancellationToken);

        // Story E: a paste site reported the supplier sandbox token five hours ago. Still untriaged.
        await FireWebhookAsync(pipeline, storyClock, "Supplier API sandbox token", pasteMonitor, now.AddHours(-5),
            "45.83.12.9", "python-requests/2.31.0", "/api/supplier/sandbox/orders", "evt-e1", cancellationToken);

        // Story F: an internal workstation presented a planted test database password.
        await FireWebhookAsync(pipeline, storyClock, "Test database user", dbAudit, now.AddDays(-5).AddHours(-2),
            "10.4.9.31", "pgAdmin/7.8", "/build/testdb", "evt-f1", cancellationToken);

        await ApplyOutcomesAsync(pipeline, storyClock, first, insiderFirst, now, cancellationToken);
    }

    private async Task ApplyOutcomesAsync(
        MirsaadPipeline pipeline,
        StoryClock storyClock,
        Detection.IngestOutcome storyA,
        Detection.IngestOutcome storyB,
        DateTime now,
        CancellationToken cancellationToken)
    {
        var responder = await db.Operators.FirstAsync(o => o.Email == "responder@mirsaad.test", cancellationToken);
        var analyst = await db.Operators.FirstAsync(o => o.Email == "analyst@mirsaad.test", cancellationToken);

        // Story B: the responder approves the block and the rotation, which contains the incident.
        if (storyB.IncidentId is { } bId)
        {
            var runB = await db.PlaybookRuns.Include(r => r.Steps).FirstAsync(r => r.IncidentId == bId, cancellationToken);
            await pipeline.Playbooks.ApproveAsync(runB.Id, responder, cancellationToken);
            await pipeline.Playbooks.ApproveAsync(runB.Id, responder, cancellationToken);

            var incidentB = await db.Incidents.FirstAsync(i => i.Id == bId, cancellationToken);
            incidentB.Assign(responder.DisplayName, storyClock.UtcNow);
            await db.SaveChangesAsync(cancellationToken);

            var sealer = new CaseSealer(db, options, storyClock);
            await sealer.SealAsync(incidentB, cancellationToken);
        }

        // Story C: the document was opened by a recipient who should not have had it; closed after review.
        var incidentC = await db.Incidents
            .OrderByDescending(i => i.OpenedAt)
            .FirstOrDefaultAsync(i => i.Title.Contains("Canary document") && i.Status == IncidentStatus.Contained, cancellationToken);

        if (incidentC is not null)
        {
            incidentC.Assign(analyst.DisplayName, storyClock.UtcNow);
            incidentC.Transition(IncidentStatus.Closed, IncidentReasonCode.ResolvedAfterReview, storyClock.UtcNow, analyst.DisplayName);
            await db.SaveChangesAsync(cancellationToken);
            var sealer = new CaseSealer(db, options, storyClock);
            await sealer.SealAsync(incidentC, cancellationToken);
        }

        // Story D: a scanner probing a fake console is noise, and the record says so.
        var scannerIncident = await db.Incidents
            .Where(i => i.Status == IncidentStatus.Open)
            .Where(i => db.Hits.Any(h => h.IncidentId == i.Id && h.UserAgent != null && h.UserAgent.Contains("masscan")))
            .FirstOrDefaultAsync(cancellationToken);

        if (scannerIncident is not null)
        {
            scannerIncident.Transition(IncidentStatus.FalsePositive, IncidentReasonCode.ScannerNoise, storyClock.UtcNow, analyst.DisplayName);
        }

        // Story F: triaged and confirmed by the analyst, left open for containment.
        var internalIncident = await db.Incidents
            .Where(i => i.Status == IncidentStatus.Open)
            .Where(i => db.Hits.Any(h => h.IncidentId == i.Id && h.SourceIp == "10.4.9.31"))
            .FirstOrDefaultAsync(cancellationToken);

        if (internalIncident is not null)
        {
            internalIncident.Assign(analyst.DisplayName, storyClock.UtcNow);
            internalIncident.Transition(IncidentStatus.Triaged, IncidentReasonCode.ConfirmedMalicious, storyClock.UtcNow, analyst.DisplayName);
        }

        await db.SaveChangesAsync(cancellationToken);
        _ = storyA;
        _ = now;
    }

    private async Task<Detection.IngestOutcome> FireWebhookAsync(
        MirsaadPipeline pipeline,
        StoryClock storyClock,
        string label,
        IngestSource source,
        DateTime at,
        string ip,
        string userAgent,
        string path,
        string externalId,
        CancellationToken cancellationToken)
    {
        var (token, credential) = ByLabel(label);
        var secret = SecretFor(token, credential);

        var payload = token.Kind == TokenKind.AwsAccessKey
            ? JsonSerializer.Serialize(new
            {
                eventID = externalId,
                eventTime = at.ToString("O"),
                eventSource = "s3.amazonaws.com",
                eventName = path.TrimStart('/').Replace('/', '.'),
                sourceIPAddress = ip,
                userAgent,
                userIdentity = new { type = "IAMUser", accessKeyId = secret, userName = credential.PublicIdentifier }
            })
            : JsonSerializer.Serialize(new
            {
                event_id = externalId,
                occurred_at = at.ToString("O"),
                source_ip = ip,
                user_agent = userAgent,
                path,
                credential = secret,
                reported_by = source.Name
            });

        var normalized = new NormalizedHit(
            HitSourceKind.Webhook,
            secret,
            null,
            ip,
            userAgent,
            "POST",
            path,
            at,
            externalId,
            payload,
            $"{token.Kind.Label()} presented to {source.Name}");

        storyClock.Set(at);
        return await pipeline.Ingestion.IngestAsync(normalized, source.Id, cancellationToken);
    }

    private async Task<Detection.IngestOutcome> FireDecoyAsync(
        MirsaadPipeline pipeline,
        StoryClock storyClock,
        string label,
        DateTime at,
        string ip,
        string userAgent,
        string method,
        string path,
        CancellationToken cancellationToken)
    {
        var (token, credential) = ByLabel(label);
        var payload = JsonSerializer.Serialize(new
        {
            @event = "decoy.request",
            token = token.Tag,
            method,
            path,
            source_ip = ip,
            user_agent = userAgent,
            submitted_user = credential.PublicIdentifier,
            at = at.ToString("O")
        });

        var normalized = new NormalizedHit(
            HitSourceKind.DecoyEndpoint,
            null,
            token.Tag.ToLowerInvariant(),
            ip,
            userAgent,
            method,
            path,
            at,
            null,
            payload,
            $"request to the decoy endpoint for {token.Label}");

        storyClock.Set(at);
        return await pipeline.Ingestion.IngestAsync(normalized, null, cancellationToken);
    }

    private async Task<Detection.IngestOutcome> FireBeaconAsync(
        MirsaadPipeline pipeline,
        StoryClock storyClock,
        string label,
        DateTime at,
        string ip,
        string userAgent,
        string referer,
        CancellationToken cancellationToken)
    {
        var (token, credential) = ByLabel(label);
        var path = credential.BeaconPath ?? "/b/" + token.Tag.ToLowerInvariant() + ".gif";
        var payload = JsonSerializer.Serialize(new
        {
            @event = "beacon.fetch",
            document = credential.PublicIdentifier,
            source_ip = ip,
            referer,
            user_agent = userAgent,
            at = at.ToString("O")
        });

        var normalized = new NormalizedHit(
            HitSourceKind.CanaryBeacon,
            null,
            token.Tag.ToLowerInvariant(),
            ip,
            userAgent,
            "GET",
            path,
            at,
            null,
            payload,
            $"tracking image in {credential.PublicIdentifier} was fetched");

        storyClock.Set(at);
        return await pipeline.Ingestion.IngestAsync(normalized, null, cancellationToken);
    }

    private (Honeytoken Token, GeneratedCredential Credential) ByLabel(string label) =>
        _planted.Values.FirstOrDefault(p => p.Token.Label == label) is { Token: not null } match
            ? match
            : throw new InvalidOperationException($"No seeded token is labelled '{label}'.");

    private string TagOf(string label) => ByLabel(label).Token.Tag.ToLowerInvariant();

    private static string? SecretFor(Honeytoken token, GeneratedCredential credential) => token.Kind switch
    {
        TokenKind.AwsAccessKey => "AKIA" + token.Tag,
        TokenKind.DatabaseCredential => "svc_" + token.Tag.ToLowerInvariant(),
        TokenKind.ApiBearerToken => "mrsd_" + token.Tag + "_" + credential.Fingerprint[..24],
        TokenKind.SshPrivateKey => credential.Secret,
        TokenKind.DecoyServiceEndpoint => credential.PublicIdentifier,
        _ => null
    };
}
