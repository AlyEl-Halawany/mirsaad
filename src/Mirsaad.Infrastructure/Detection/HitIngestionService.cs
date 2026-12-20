using Mirsaad.Infrastructure.Data;
using Microsoft.EntityFrameworkCore;
using Mirsaad.Domain.Common;
using Mirsaad.Domain.Correlation;
using Mirsaad.Domain.Detection;
using Mirsaad.Domain.Detection.Classification;
using Mirsaad.Domain.Detection.Ingest;
using Mirsaad.Domain.Escalation;
using Mirsaad.Domain.Evidence;
using Mirsaad.Domain.Incidents;
using Mirsaad.Domain.Sources;
using Mirsaad.Domain.Tokens;
using Mirsaad.Infrastructure.Configuration;
using Mirsaad.Infrastructure.Playbooks;
using Mirsaad.Infrastructure.Sources;

namespace Mirsaad.Infrastructure.Detection;

public sealed record IngestOutcome(
    bool Accepted,
    string Reason,
    Guid? HitId = null,
    Guid? IncidentId = null,
    string? IncidentReference = null,
    bool IncidentOpened = false,
    string? Severity = null,
    bool Throttled = false,
    string? CaseKey = null,
    string? Reputation = null)
{
    public static IngestOutcome Rejected(string reason) => new(false, reason);
}

/// <summary>
/// The pipeline: recognise the credential, weigh the source, classify the use, write the hit,
/// correlate it, open or extend the case, snapshot the evidence, start the playbook and tell the
/// console. Every step records why it did what it did, so a hit can be replayed by hand from the
/// case file.
/// </summary>
public sealed class HitIngestionService(
    MirsaadDbContext db,
    CredentialRecognizer recognizer,
    HitClassifier classifier,
    IncidentCorrelator correlator,
    EfHitHistory history,
    NetworkClassifier networks,
    SourceProfileStore profiles,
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

        var now = clock.UtcNow;
        var address = SourceAddress.Parse(hit.SourceIp);
        var profile = await profiles.GetOrCreateAsync(address, now, cancellationToken);

        var requestsInWindow = await db.Hits.CountAsync(
            h => h.SourceIp == hit.SourceIp && h.OccurredAt >= hit.OccurredAt - RequestWindow,
            cancellationToken);

        var isInternal = networks.IsInternal(hit.SourceIp);
        var interactive = IsInteractive(hit.SourceKind, hit.Method, hit.Path);
        var agentFamily = SourceAttributionPolicy.AgentFamily(hit.UserAgent);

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

        var deliberation = DeliberationScore.Compute(new DeliberationSignals(
            InteractiveSubmission: interactive,
            DormantToken: token.ArmedAt is { } armed && hit.OccurredAt - armed >= DormantTokenRule.Threshold,
            OffHours: OffHoursRule.IsOffHours(hit.OccurredAt),
            LowAndSlow: requestsInWindow is >= 2 and <= 5,
            SignedSurface: hit.SourceKind == HitSourceKind.Webhook,
            BrowserAgent: SourceAttributionPolicy.IsBrowserFamily(agentFamily),
            RequestsFromSourceInWindow: requestsInWindow));

        var assessment = SourceReputation.Assess(profile.SnapshotAt(now));
        var adjusted = SourceReputation.Apply(verdict, assessment, verdict.Classification.IsDeliberate());

        profile.Observe(
            SourceReputation.Observe(
                address,
                token.Id,
                token.CampaignId,
                hit.UserAgent,
                adjusted.Classification,
                interactive,
                deliberation,
                now),
            now);

        var snapshot = profile.SnapshotAt(now);
        var sharing = SharedSourceDetector.Assess(snapshot, requestsInWindow, interactive);
        var attribution = SourceAttributionPolicy.Derive(address, sharing, hit.UserAgent, interactive);

        // A deliberate use is never rate limited. What counts as deliberate here is the behaviour, not
        // the label: a scanner that presents a real key is still a scanner, and letting its volume
        // through on the strength of the label is exactly how a flood buries the one hit that matters.
        var mustAdmit = interactive ||
                        adjusted.Classification == HitClassification.InsiderRisk ||
                        deliberation >= AdaptiveThresholdPolicy.For(SourceReputationTier.Unknown, false).MinimumDeliberation;
        var admission = SourceRateLimit.Evaluate(profile, assessment.Tier, mustAdmit, now);

        var record = new Hit(
            token.Id,
            hit.SourceKind,
            hit.OccurredAt,
            now,
            hit.SourceIp,
            hit.UserAgent,
            hit.Method,
            hit.Path,
            adjusted.Classification,
            adjusted.Confidence,
            adjusted.Reasons,
            dedupeKey,
            hit.RawPayload,
            sourceId);

        db.Hits.Add(record);
        token.RecordHit(hit.OccurredAt);

        var decision = await CorrelateAsync(
            hit,
            token,
            record,
            adjusted,
            assessment,
            admission,
            attribution,
            sharing,
            deliberation,
            profile,
            isInternal,
            cancellationToken);

        var (incident, opened) = await ApplyAsync(
            hit,
            token,
            record,
            adjusted,
            decision,
            admission,
            cancellationToken);

        await db.SaveChangesAsync(cancellationToken);

        if (incident is null)
        {
            return new IngestOutcome(
                true,
                admission.Reason,
                record.Id,
                null,
                null,
                false,
                null,
                !admission.Admitted,
                attribution.CaseKey,
                assessment.Tier.ToString());
        }

        var run = await playbooks.TryStartAsync(incident, token, hit.SourceIp, cancellationToken);
        await db.SaveChangesAsync(cancellationToken);

        await PublishAsync(incident, token, record, adjusted, opened, run, cancellationToken);

        return new IngestOutcome(
            true,
            admission.Admitted ? "recorded" : admission.Reason,
            record.Id,
            incident.Id,
            incident.Reference,
            opened,
            incident.Severity.Label(),
            !admission.Admitted,
            attribution.CaseKey,
            assessment.Tier.ToString());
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
        ReputationAdjustedVerdict verdict,
        SourceReputationAssessment assessment,
        IngestAdmission admission,
        SourceAttribution attribution,
        SharedSourceAssessment sharing,
        double deliberation,
        SourceProfile profile,
        bool isInternal,
        CancellationToken cancellationToken)
    {
        var sourceHistory = await history.RecentBySourceAsync(hit.SourceIp, hit.OccurredAt - HistoryWindow, cancellationToken);
        var tokenHistory = await history.RecentByTokenAsync(token.Id, hit.OccurredAt - HistoryWindow, cancellationToken);

        var openIncidentId = await FindOpenCaseAsync(hit, attribution, sharing, cancellationToken);

        var current = new HitRecord(
            record.Id,
            token.Id,
            token.CampaignId,
            hit.SourceIp,
            hit.OccurredAt,
            token.SeverityIfTouched,
            verdict.Classification,
            hit.Method,
            hit.Path,
            hit.UserAgent);

        var source = new SourceContext(
            assessment.Tier,
            sharing.Shared,
            sharing.Reason,
            deliberation,
            verdict.Confidence,
            !admission.Admitted,
            profile.SuppressedHits,
            attribution.CaseKey);

        return correlator.Evaluate(new CorrelationInput(
            current,
            sourceHistory,
            tokenHistory,
            token.ArmedAt,
            openIncidentId,
            isInternal,
            source));
    }

    /// <summary>
    /// The open case this hit belongs to, matched on the case key rather than on the address, so two
    /// subscribers behind one carrier NAT do not land in one case and one actor's flood does not
    /// swallow another's.
    /// </summary>
    private async Task<Guid?> FindOpenCaseAsync(
        NormalizedHit hit,
        SourceAttribution attribution,
        SharedSourceAssessment sharing,
        CancellationToken cancellationToken)
    {
        var since = hit.OccurredAt - HistoryWindow;

        var candidates = await db.Incidents
            .Where(i => (i.Status == IncidentStatus.Open || i.Status == IncidentStatus.Triaged) && i.SealedAt == null)
            .Where(i => db.Hits.Any(h => h.IncidentId == i.Id && h.SourceIp == hit.SourceIp && h.OccurredAt >= since))
            .OrderByDescending(i => i.OpenedAt)
            .Select(i => i.Id)
            .Take(25)
            .ToListAsync(cancellationToken);

        if (candidates.Count == 0)
        {
            return null;
        }

        var rows = await db.Hits
            .Where(h => h.IncidentId != null && candidates.Contains(h.IncidentId.Value) && h.SourceIp == hit.SourceIp && h.OccurredAt >= since)
            .Select(h => new { h.IncidentId, h.SourceKind, h.Method, h.Path, h.UserAgent })
            .ToListAsync(cancellationToken);

        var address = SourceAddress.Parse(hit.SourceIp);
        var matching = rows
            .Where(row => CaseKeyFor(address, sharing, row.SourceKind, row.Method, row.Path, row.UserAgent) == attribution.CaseKey)
            .Select(row => row.IncidentId!.Value)
            .ToHashSet();

        foreach (var candidate in candidates)
        {
            if (matching.Contains(candidate))
            {
                return candidate;
            }
        }

        return null;
    }

    private async Task<(Incident? Incident, bool Opened)> ApplyAsync(
        NormalizedHit hit,
        Honeytoken token,
        Hit record,
        ReputationAdjustedVerdict verdict,
        CorrelationDecision decision,
        IngestAdmission admission,
        CancellationToken cancellationToken)
    {
        if (!admission.Admitted && decision.AttachToIncidentId is null)
        {
            // Recorded, not escalated, and no case opened: this is the budget doing its job on a
            // source that is already making too much noise to be worth a case per hit.
            return (null, false);
        }

        var opened = false;
        Incident incident;

        if (decision.AttachToIncidentId is { } incidentId)
        {
            incident = await db.Incidents.FirstAsync(i => i.Id == incidentId, cancellationToken);
            incident.RegisterDetection(hit.OccurredAt, hit.SourceIp, verdict.Classification.Label());

            if (admission.Admitted)
            {
                incident.Escalate(decision.Severity, decision.RiskScore, decision.Summary, clock.UtcNow);
            }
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

        if (admission.Admitted)
        {
            db.EvidenceItems.Add(new EvidenceItem(
                incident.Id,
                "hit-payload",
                $"{verdict.Classification.Label()} from {hit.SourceIp} at {hit.OccurredAt:u}",
                hit.RawPayload,
                await NextEvidencePositionAsync(incident.Id, cancellationToken),
                clock.UtcNow));
        }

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
        ReputationAdjustedVerdict verdict,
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

    private static bool IsInteractive(HitSourceKind kind, string method, string path) =>
        kind == HitSourceKind.DecoyEndpoint &&
        method.Equals("POST", StringComparison.OrdinalIgnoreCase) &&
        path.Contains("login", StringComparison.OrdinalIgnoreCase);

    private static string CaseKeyFor(
        SourceAddress address,
        SharedSourceAssessment sharing,
        HitSourceKind kind,
        string method,
        string path,
        string? userAgent) =>
        SourceAttributionPolicy.Derive(address, sharing, userAgent, IsInteractive(kind, method, path)).CaseKey;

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
