using Mirsaad.Infrastructure.Data;
using Microsoft.EntityFrameworkCore;
using Mirsaad.Domain.Common;
using Mirsaad.Domain.Correlation;
using Mirsaad.Domain.Detection;
using Mirsaad.Domain.Detection.Classification;
using Mirsaad.Domain.Detection.Ingest;
using Mirsaad.Domain.Evidence;
using Mirsaad.Domain.Incidents;
using Mirsaad.Domain.Tokens;
using Mirsaad.Infrastructure.Configuration;
using Mirsaad.Infrastructure.Playbooks;

namespace Mirsaad.Infrastructure.Detection;

public sealed record IngestOutcome(
    bool Accepted,
    string Reason,
    Guid? HitId = null,
    Guid? IncidentId = null,
    string? IncidentReference = null,
    bool IncidentOpened = false,
    string? Severity = null)
{
    public static IngestOutcome Rejected(string reason) => new(false, reason);
}

/// <summary>
/// The pipeline: recognise the credential, classify the use, write the hit, correlate it, open or
/// extend the incident, snapshot the evidence, start the playbook and tell the console. Every step
/// records why it did what it did, so a hit can be replayed by hand from the case file.
/// </summary>
public sealed class HitIngestionService(
    MirsaadDbContext db,
    CredentialRecognizer recognizer,
    HitClassifier classifier,
    IncidentCorrelator correlator,
    EfHitHistory history,
    NetworkClassifier networks,
    PlaybookService playbooks,
    IClock clock,
    ILiveNotifier notifier)
{
    private static readonly TimeSpan HistoryWindow = TimeSpan.FromHours(24);
    private static readonly TimeSpan RequestWindow = TimeSpan.FromMinutes(15);

    public async Task<IngestOutcome> IngestAsync(
        NormalizedHit hit,
        Guid? sourceId = null,
        CancellationToken cancellationToken = default)
    {
        var token = await ResolveTokenAsync(hit, cancellationToken);
        if (token is null)
        {
            return IngestOutcome.Rejected("the credential does not belong to any token this platform planted");
        }

        if (!token.Status.CanDetonate())
        {
            return IngestOutcome.Rejected(
                $"token {token.Label} is {token.Status.Label().ToLowerInvariant()}, so hits on it are ignored");
        }

        var dedupeKey = BuildDedupeKey(hit, token.Id);
        if (await db.Hits.AnyAsync(h => h.DedupeKey == dedupeKey, cancellationToken))
        {
            return IngestOutcome.Rejected("this event was already recorded");
        }

        var requestsInWindow = await db.Hits.CountAsync(
            h => h.SourceIp == hit.SourceIp && h.OccurredAt >= hit.OccurredAt - RequestWindow,
            cancellationToken);

        var isInternal = networks.IsInternal(hit.SourceIp);
        var signals = new HitSignals(
            hit.SourceKind,
            token.Kind,
            hit.Method,
            hit.Path,
            hit.UserAgent,
            hit.SourceIp,
            isInternal,
            requestsInWindow,
            hit.OccurredAt);

        var verdict = classifier.Classify(signals);

        var record = new Hit(
            token.Id,
            hit.SourceKind,
            hit.OccurredAt,
            clock.UtcNow,
            hit.SourceIp,
            hit.UserAgent,
            hit.Method,
            hit.Path,
            verdict.Classification,
            verdict.Confidence,
            verdict.Reasons,
            dedupeKey,
            hit.RawPayload,
            sourceId);

        db.Hits.Add(record);
        token.RecordHit(hit.OccurredAt);

        var decision = await CorrelateAsync(hit, token, record, verdict, isInternal, cancellationToken);
        var (incident, opened) = await ApplyAsync(hit, token, record, verdict, decision, cancellationToken);

        await db.SaveChangesAsync(cancellationToken);

        var run = await playbooks.TryStartAsync(incident, token, hit.SourceIp, cancellationToken);
        await db.SaveChangesAsync(cancellationToken);

        await PublishAsync(incident, token, record, verdict, opened, run, cancellationToken);

        return new IngestOutcome(
            true,
            "recorded",
            record.Id,
            incident.Id,
            incident.Reference,
            opened,
            incident.Severity.Label());
    }

    private async Task<Honeytoken?> ResolveTokenAsync(NormalizedHit hit, CancellationToken cancellationToken)
    {
        if (!string.IsNullOrWhiteSpace(hit.DecoySlug))
        {
            var tag = TokenTags.Normalise(hit.DecoySlug);
            var byTag = await db.Tokens.FirstOrDefaultAsync(t => t.Tag == tag, cancellationToken);
            if (byTag is not null)
            {
                return byTag;
            }
        }

        var match = await recognizer.RecognizeAsync(hit.Credential, cancellationToken);
        return match is null
            ? null
            : await db.Tokens.FirstOrDefaultAsync(t => t.Id == match.TokenId, cancellationToken);
    }

    private async Task<CorrelationDecision> CorrelateAsync(
        NormalizedHit hit,
        Honeytoken token,
        Hit record,
        ClassificationResult verdict,
        bool isInternal,
        CancellationToken cancellationToken)
    {
        var sourceHistory = await history.RecentBySourceAsync(hit.SourceIp, hit.OccurredAt - HistoryWindow, cancellationToken);
        var tokenHistory = await history.RecentByTokenAsync(token.Id, hit.OccurredAt - HistoryWindow, cancellationToken);

        var openIncidentId = await db.Incidents
            .Where(i => i.Status == IncidentStatus.Open || i.Status == IncidentStatus.Triaged)
            .Where(i => db.Hits.Any(h =>
                h.IncidentId == i.Id &&
                h.SourceIp == hit.SourceIp &&
                h.OccurredAt >= hit.OccurredAt - HistoryWindow))
            .OrderByDescending(i => i.OpenedAt)
            .Select(i => (Guid?)i.Id)
            .FirstOrDefaultAsync(cancellationToken);

        var current = new HitRecord(
            record.Id,
            token.Id,
            token.CampaignId,
            hit.SourceIp,
            hit.OccurredAt,
            token.SeverityIfTouched,
            verdict.Classification,
            hit.Method,
            hit.Path);

        return correlator.Evaluate(new CorrelationInput(
            current,
            sourceHistory,
            tokenHistory,
            token.ArmedAt,
            openIncidentId,
            isInternal));
    }

    private async Task<(Incident Incident, bool Opened)> ApplyAsync(
        NormalizedHit hit,
        Honeytoken token,
        Hit record,
        ClassificationResult verdict,
        CorrelationDecision decision,
        CancellationToken cancellationToken)
    {
        var opened = false;
        Incident incident;

        if (decision.AttachToIncidentId is { } incidentId)
        {
            incident = await db.Incidents.FirstAsync(i => i.Id == incidentId, cancellationToken);
            incident.RegisterDetection(hit.OccurredAt, hit.SourceIp, verdict.Classification.Label());
            incident.Escalate(decision.Severity, decision.RiskScore, decision.Summary, clock.UtcNow);
        }
        else
        {
            incident = new Incident(
                await NextReferenceAsync(cancellationToken),
                $"{token.Kind.Label()} '{token.Label}' detonated",
                decision.Severity,
                decision.RiskScore,
                token.Id,
                clock.UtcNow,
                decision.Summary);

            db.Incidents.Add(incident);
            opened = true;
            incident.RegisterDetection(hit.OccurredAt, hit.SourceIp, verdict.Classification.Label());
            incident.AddTimeline(
                clock.UtcNow,
                "detection",
                $"Token {token.Tag} ({token.Kind.Label().ToLowerInvariant()}) was used from {hit.SourceIp} via {hit.SourceKind.Label().ToLowerInvariant()}.");
        }

        foreach (var finding in decision.Findings)
        {
            incident.Merge(finding, clock.UtcNow);
        }

        record.AttachToIncident(incident.Id);

        db.EvidenceItems.Add(new EvidenceItem(
            incident.Id,
            "hit-payload",
            $"{verdict.Classification.Label()} from {hit.SourceIp} at {hit.OccurredAt:u}",
            hit.RawPayload,
            await NextEvidencePositionAsync(incident.Id, cancellationToken),
            clock.UtcNow));

        return (incident, opened);
    }

    private async Task<string> NextReferenceAsync(CancellationToken cancellationToken)
    {
        var year = clock.UtcNow.Year;
        var count = await db.Incidents.CountAsync(i => i.OpenedAt.Year == year, cancellationToken);
        return $"INC-{year}-{count + 1:0000}";
    }

    private async Task<int> NextEvidencePositionAsync(Guid incidentId, CancellationToken cancellationToken)
    {
        var highest = await db.EvidenceItems
            .Where(e => e.IncidentId == incidentId)
            .Select(e => (int?)e.Position)
            .MaxAsync(cancellationToken);

        return highest is null ? 0 : highest.Value + 1;
    }

    private async Task PublishAsync(
        Incident incident,
        Honeytoken token,
        Hit record,
        ClassificationResult verdict,
        bool opened,
        Domain.Playbooks.PlaybookRun? run,
        CancellationToken cancellationToken)
    {
        var severity = incident.Severity.Label().ToLowerInvariant();

        await notifier.PublishAsync(
            new LiveEvent(
                "hit.received",
                $"{token.Kind.Label()} {token.Tag} used from {record.SourceIp}",
                $"{verdict.Classification.Label()} - confidence {verdict.Confidence:0.00} - {record.Method} {record.Path}",
                clock.UtcNow,
                incident.Id,
                token.Id,
                severity),
            cancellationToken);

        await notifier.PublishAsync(
            new LiveEvent(
                opened ? "incident.opened" : "incident.updated",
                opened
                    ? $"{incident.Reference} opened"
                    : $"{incident.Reference} escalated to {incident.Severity.Label()}",
                incident.Title,
                clock.UtcNow,
                incident.Id,
                token.Id,
                severity),
            cancellationToken);

        if (run is { Status: Domain.Playbooks.PlaybookRunStatus.AwaitingApproval })
        {
            await notifier.PublishAsync(
                new LiveEvent(
                    "playbook.approval",
                    $"Approval needed on {incident.Reference}",
                    run.AwaitingStep?.Title ?? "A response step is waiting for a responder.",
                    clock.UtcNow,
                    incident.Id,
                    token.Id,
                    "alert"),
                cancellationToken);
        }
    }

    private static string BuildDedupeKey(NormalizedHit hit, Guid tokenId)
    {
        if (!string.IsNullOrWhiteSpace(hit.ExternalEventId))
        {
            return $"{tokenId:N}:{hit.ExternalEventId}";
        }

        var minute = Mirsaad.Domain.Common.Utc.Normalise(hit.OccurredAt).ToString("yyyyMMddHHmm");
        return $"{tokenId:N}:{hit.SourceIp}:{hit.Path}:{minute}";
    }
}
