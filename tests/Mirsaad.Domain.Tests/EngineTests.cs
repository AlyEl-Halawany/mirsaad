using Mirsaad.Domain.Common;
using Mirsaad.Domain.Correlation;
using Mirsaad.Domain.Detection;
using Mirsaad.Domain.Evidence;
using Mirsaad.Domain.Identity;
using Mirsaad.Domain.Incidents;
using Mirsaad.Domain.Playbooks;
using Mirsaad.Domain.Reporting;
using Mirsaad.Domain.Tokens;

namespace Mirsaad.Domain.Tests;

public sealed class EngineTests
{
    private static readonly DateTime Now = new(2026, 12, 9, 3, 0, 0, DateTimeKind.Utc);

    private static HitRecord Hit(
        Guid tokenId,
        string ip = "203.0.113.47",
        Guid? campaignId = null,
        DateTime? at = null,
        IncidentSeverity severity = IncidentSeverity.High,
        HitClassification classification = HitClassification.CredentialMisuse) =>
        new(Guid.NewGuid(), tokenId, campaignId ?? Guid.NewGuid(), ip, at ?? Now,
            severity, classification, "POST", "/sts/GetCallerIdentity");

    private static CorrelationInput Input(
        HitRecord hit,
        IReadOnlyList<HitRecord>? sourceHistory = null,
        IReadOnlyList<HitRecord>? tokenHistory = null,
        DateTime? armedAt = null,
        Guid? openIncidentId = null,
        bool internalSource = false) =>
        new(hit, sourceHistory ?? [], tokenHistory ?? [], armedAt, openIncidentId, internalSource);

    [Fact]
    public void Three_uses_of_one_token_in_half_an_hour_raises_the_case_to_high()
    {
        var tokenId = Guid.NewGuid();
        var hit = Hit(tokenId, at: Now);
        var history = new[] { Hit(tokenId, at: Now.AddMinutes(-5)), Hit(tokenId, at: Now.AddMinutes(-11)) };

        var finding = new RepeatAccessRule().Evaluate(Input(hit, tokenHistory: history));

        Assert.NotNull(finding);
        Assert.Equal(IncidentSeverity.High, finding!.EscalateTo);
        Assert.Contains("3 uses", finding.Reason);
    }

    [Fact]
    public void Two_uses_do_not_trigger_the_repeat_rule()
    {
        var tokenId = Guid.NewGuid();
        var hit = Hit(tokenId, at: Now);

        var finding = new RepeatAccessRule().Evaluate(Input(hit, tokenHistory: [Hit(tokenId, at: Now.AddMinutes(-5))]));

        Assert.Null(finding);
    }

    [Fact]
    public void One_source_touching_two_tokens_links_the_hits()
    {
        var hit = Hit(Guid.NewGuid());
        var history = new[] { Hit(Guid.NewGuid(), at: Now.AddHours(-2)) };

        var finding = new SameSourceAcrossTokensRule().Evaluate(Input(hit, sourceHistory: history));

        Assert.NotNull(finding);
        Assert.Equal(IncidentSeverity.High, finding!.EscalateTo);
    }

    [Fact]
    public void Tokens_from_two_campaigns_make_the_incident_critical()
    {
        var hit = Hit(Guid.NewGuid());
        var history = new[] { Hit(Guid.NewGuid(), campaignId: Guid.NewGuid(), at: Now.AddHours(-1)) };

        var finding = new CrossCampaignRule().Evaluate(Input(hit, sourceHistory: history));

        Assert.NotNull(finding);
        Assert.Equal(IncidentSeverity.Critical, finding!.EscalateTo);
    }

    [Fact]
    public void The_correlator_keeps_every_finding_and_the_worst_escalation()
    {
        var tokenId = Guid.NewGuid();
        var hit = Hit(tokenId);
        var sourceHistory = new[] { Hit(Guid.NewGuid(), campaignId: Guid.NewGuid(), at: Now.AddHours(-1)) };
        var tokenHistory = new[] { Hit(tokenId, at: Now.AddMinutes(-4)), Hit(tokenId, at: Now.AddMinutes(-9)) };

        var decision = new IncidentCorrelator(CorrelationRuleCatalogue.Rules)
            .Evaluate(Input(hit, sourceHistory, tokenHistory, armedAt: Now.AddDays(-40)));

        Assert.Equal(IncidentSeverity.Critical, decision.Severity);
        Assert.True(decision.Findings.Count >= 4);
        Assert.Contains(decision.Findings, f => f.Rule == "repeat-access");
        Assert.Contains(decision.Findings, f => f.Rule == "cross-campaign");
        Assert.Contains(decision.Findings, f => f.Rule == "dormant-token");
        Assert.InRange(decision.RiskScore, 1, 100);
    }

    [Fact]
    public void An_existing_open_incident_for_the_source_is_reused_instead_of_opening_a_second()
    {
        var incidentId = Guid.NewGuid();
        var hit = Hit(Guid.NewGuid());

        var decision = new IncidentCorrelator(CorrelationRuleCatalogue.Rules)
            .Evaluate(Input(hit, openIncidentId: incidentId));

        Assert.False(decision.OpensNewIncident);
        Assert.Equal(incidentId, decision.AttachToIncidentId);
    }

    [Fact]
    public void An_incident_cannot_skip_from_open_to_closed()
    {
        Assert.Throws<DomainException>(() =>
            IncidentTransitions.EnsureAllowed(IncidentStatus.Open, IncidentStatus.Closed, IncidentReasonCode.ResolvedAfterReview));
    }

    [Fact]
    public void A_closure_needs_a_reason_that_justifies_it()
    {
        Assert.Throws<DomainException>(() =>
            IncidentTransitions.EnsureAllowed(IncidentStatus.Triaged, IncidentStatus.FalsePositive, IncidentReasonCode.PlaybookContained));
    }

    [Fact]
    public void Containment_records_the_time_and_the_reason()
    {
        var incident = NewIncident();

        incident.Transition(IncidentStatus.Contained, IncidentReasonCode.PlaybookContained, Now, "Tarek");

        Assert.Equal(IncidentStatus.Contained, incident.Status);
        Assert.Equal(Now, incident.ContainedAt);
        Assert.Contains(incident.Timeline, entry => entry.Message.Contains("Contained"));
    }

    [Fact]
    public void Escalation_never_lowers_a_severity_or_a_score()
    {
        var incident = NewIncident(IncidentSeverity.High, 70);

        incident.Escalate(IncidentSeverity.Medium, 40, "lower", Now);

        Assert.Equal(IncidentSeverity.High, incident.Severity);
        Assert.Equal(70, incident.RiskScore);
    }

    [Fact]
    public void A_playbook_runs_its_automatic_steps_and_stops_at_the_first_approval()
    {
        var run = new PlaybookExecutor(new IResponseAction[] { new FakeAction("snapshot-evidence"), new FakeAction("block-source-ip") })
            .Start(NewPlaybook(), Guid.NewGuid(), Now);

        var executed = new PlaybookExecutor(new IResponseAction[] { new FakeAction("snapshot-evidence"), new FakeAction("block-source-ip") })
            .RunAsync(run, Context(), Now).GetAwaiter().GetResult();

        Assert.Equal(PlaybookRunStatus.AwaitingApproval, executed.Status);
        Assert.Equal(PlaybookStepStatus.Succeeded, executed.Steps[0].Status);
        Assert.Equal(PlaybookStepStatus.AwaitingApproval, executed.Steps[1].Status);
        Assert.NotNull(executed.Steps[0].Output);
    }

    [Fact]
    public void Approving_the_waiting_step_finishes_the_run()
    {
        var executor = new PlaybookExecutor(new IResponseAction[] { new FakeAction("snapshot-evidence"), new FakeAction("block-source-ip") });
        var run = executor.Start(NewPlaybook(), Guid.NewGuid(), Now);
        executor.RunAsync(run, Context(), Now).GetAwaiter().GetResult();

        executor.ApproveAsync(run, "Tarek", Context(), Now.AddMinutes(2)).GetAwaiter().GetResult();

        Assert.Equal(PlaybookRunStatus.Completed, run.Status);
        Assert.All(run.Steps, step => Assert.Equal(PlaybookStepStatus.Succeeded, step.Status));
        Assert.Equal("Tarek", run.Steps[1].DecidedBy);
    }

    [Fact]
    public void Rejecting_a_step_aborts_the_run_and_skips_what_is_left()
    {
        var executor = new PlaybookExecutor(new IResponseAction[]
        {
            new FakeAction("snapshot-evidence"),
            new FakeAction("block-source-ip"),
            new FakeAction("rotate-adjacent-credentials")
        });
        var run = executor.Start(NewPlaybook(withThirdStep: true), Guid.NewGuid(), Now);
        executor.RunAsync(run, Context(), Now).GetAwaiter().GetResult();

        executor.Reject(run, "Tarek", "change window is closed", Now.AddMinutes(1));

        Assert.Equal(PlaybookRunStatus.Aborted, run.Status);
        Assert.Equal(PlaybookStepStatus.Rejected, run.Steps[1].Status);
        Assert.Equal(PlaybookStepStatus.Skipped, run.Steps[2].Status);
        Assert.Contains("change window", run.AbortReason);
    }

    [Fact]
    public void A_failing_action_fails_the_run_instead_of_continuing()
    {
        var executor = new PlaybookExecutor(new IResponseAction[] { new FailingAction("snapshot-evidence") });
        var run = executor.Start(NewPlaybook(), Guid.NewGuid(), Now);

        executor.RunAsync(run, Context(), Now).GetAwaiter().GetResult();

        Assert.Equal(PlaybookRunStatus.Failed, run.Status);
        Assert.Equal(PlaybookStepStatus.Failed, run.Steps[0].Status);
    }

    [Fact]
    public void A_step_with_no_handler_fails_loudly()
    {
        var executor = new PlaybookExecutor(Array.Empty<IResponseAction>());
        var run = executor.Start(NewPlaybook(), Guid.NewGuid(), Now);

        executor.RunAsync(run, Context(), Now).GetAwaiter().GetResult();

        Assert.Equal(PlaybookRunStatus.Failed, run.Status);
        Assert.Contains("handler", run.Steps[0].Error, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void An_approval_that_only_a_responder_may_give_is_declared_on_the_step()
    {
        var playbook = NewPlaybook();

        Assert.False(playbook.Steps[0].RequiresApproval);
        Assert.True(playbook.Steps[1].RequiresApproval);
        Assert.Equal(OperatorRole.Responder, playbook.Steps[1].ApproverRole);
    }

    [Fact]
    public void A_playbook_only_covers_the_severities_and_kinds_it_declares()
    {
        var playbook = NewPlaybook();

        Assert.True(playbook.Covers(IncidentSeverity.High, TokenKind.AwsAccessKey));
        Assert.False(playbook.Covers(IncidentSeverity.Low, TokenKind.AwsAccessKey));
        Assert.False(playbook.Covers(IncidentSeverity.Critical, TokenKind.CanaryDocument));
    }

    [Fact]
    public void The_manifest_root_changes_when_one_byte_of_evidence_changes()
    {
        var first = EvidenceManifest.HashLeaf("hit-payload", "{\"a\":1}");
        var second = EvidenceManifest.HashLeaf("hit-payload", "{\"a\":2}");

        Assert.NotEqual(first, second);
        Assert.NotEqual(EvidenceManifest.BuildRoot([first, second]), EvidenceManifest.BuildRoot([first, first]));
    }

    [Fact]
    public void Every_leaf_proves_against_the_root_it_was_built_from()
    {
        var leaves = Enumerable.Range(0, 7).Select(i => EvidenceManifest.HashLeaf("hit-payload", $"{{\"n\":{i}}}")).ToList();
        var root = EvidenceManifest.BuildRoot(leaves);

        for (var i = 0; i < leaves.Count; i++)
        {
            var proof = EvidenceManifest.BuildProof(leaves, i);
            Assert.True(EvidenceManifest.Verify(leaves[i], proof, root), $"leaf {i} did not verify");
        }
    }

    [Fact]
    public void A_tampered_leaf_fails_to_verify_against_the_root()
    {
        var leaves = Enumerable.Range(0, 4).Select(i => EvidenceManifest.HashLeaf("hit-payload", $"{{\"n\":{i}}}")).ToList();
        var root = EvidenceManifest.BuildRoot(leaves);
        var proof = EvidenceManifest.BuildProof(leaves, 2);
        var tampered = EvidenceManifest.HashLeaf("hit-payload", "{\"n\":\"changed\"}");

        Assert.False(EvidenceManifest.Verify(tampered, proof, root));
    }

    [Fact]
    public void Coverage_counts_detonation_cold_tokens_and_time_to_detect()
    {
        var tokens = new[]
        {
            new TokenSnapshot(Guid.NewGuid(), TokenKind.AwsAccessKey, Guid.NewGuid(), TokenStatus.Armed, Now.AddDays(-10), Now.AddDays(-9), 3),
            new TokenSnapshot(Guid.NewGuid(), TokenKind.DatabaseCredential, Guid.NewGuid(), TokenStatus.Armed, Now.AddDays(-20), null, 0),
            new TokenSnapshot(Guid.NewGuid(), TokenKind.CanaryDocument, Guid.NewGuid(), TokenStatus.Armed, Now.AddDays(-2), null, 0)
        };

        var incidents = new[]
        {
            new IncidentSnapshot(Guid.NewGuid(), IncidentSeverity.High, IncidentStatus.Contained, Now.AddHours(-6), Now.AddHours(-5), Now.AddHours(-2), 2),
            new IncidentSnapshot(Guid.NewGuid(), IncidentSeverity.Low, IncidentStatus.FalsePositive, Now.AddDays(-1), null, null, 1)
        };

        var report = MetricsCalculator.Build(tokens, incidents, new Dictionary<string, int> { ["repeat-access"] = 1 }, Now);

        Assert.Equal(3, report.ArmedTokens);
        Assert.Equal(1, report.DetonatedTokens);
        Assert.Equal(0.333, report.DetonationRate);
        Assert.Equal(24, report.MeanTimeToDetectHours);
        Assert.Equal(4, report.MeanTimeToContainHours);
        Assert.Equal(0.5, report.FalsePositiveRate);
        Assert.Equal(1, report.ColdTokens);
    }

    private static Incident NewIncident(IncidentSeverity severity = IncidentSeverity.High, double risk = 70) =>
        new("INC-2026-0001", "AWS access key detonated", severity, risk, Guid.NewGuid(), Now);

    private static ResponseActionContext Context() => new(Guid.NewGuid(), Guid.NewGuid(), "203.0.113.47", "playbook");

    private static Playbook NewPlaybook(bool withThirdStep = false)
    {
        var steps = new List<PlaybookStep>
        {
            new(1, "snapshot-evidence", "Snapshot the evidence"),
            new(2, "block-source-ip", "Block the source", requiresApproval: true, approverRole: OperatorRole.Responder)
        };

        if (withThirdStep)
        {
            steps.Add(new PlaybookStep(3, "rotate-adjacent-credentials", "Rotate neighbours"));
        }

        return new Playbook("test-playbook", "Test playbook", "for tests", IncidentSeverity.High, steps, [TokenKind.AwsAccessKey]);
    }

    private sealed class FakeAction(string key) : IResponseAction
    {
        public string Key => key;

        public Task<ResponseActionResult> ExecuteAsync(ResponseActionContext context, CancellationToken cancellationToken = default) =>
            Task.FromResult(ResponseActionResult.Ok($"{key} done"));
    }

    private sealed class FailingAction(string key) : IResponseAction
    {
        public string Key => key;

        public Task<ResponseActionResult> ExecuteAsync(ResponseActionContext context, CancellationToken cancellationToken = default) =>
            Task.FromResult(ResponseActionResult.Failed("the upstream system refused the change"));
    }
}
