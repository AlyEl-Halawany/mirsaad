using Mirsaad.Domain.Correlation;
using Mirsaad.Domain.Detection;
using Mirsaad.Domain.Escalation;
using Mirsaad.Domain.Incidents;
using Mirsaad.Domain.Sources;

namespace Mirsaad.Domain.Tests;

public sealed class AdaptiveEscalationTests
{
    private static readonly DateTime Now = new(2026, 12, 9, 10, 0, 0, DateTimeKind.Utc);
    private static readonly Guid Campaign = Guid.Parse("aaaaaaaa-1111-1111-1111-111111111111");

    private static CorrelationInput Input(
        double confidence,
        double deliberation,
        SourceReputationTier tier = SourceReputationTier.Unknown,
        bool shared = false,
        bool suppressed = false,
        int suppressedHits = 0,
        HitClassification classification = HitClassification.CredentialMisuse,
        IncidentSeverity severity = IncidentSeverity.Medium) =>
        new(
            new HitRecord(Guid.NewGuid(), Guid.NewGuid(), Campaign, "203.0.113.47", Now, severity, classification, "POST", "/d/abc/login"),
            [],
            [],
            Now.AddDays(-45),
            null,
            false,
            new SourceContext(tier, shared, "shared", deliberation, confidence, suppressed, suppressedHits, "src:203.0.113.47"));

    [Fact]
    public void An_interactive_submission_carries_the_most_weight_on_its_own()
    {
        var score = DeliberationScore.Compute(new DeliberationSignals(
            InteractiveSubmission: true,
            DormantToken: false,
            OffHours: false,
            LowAndSlow: false,
            SignedSurface: false,
            BrowserAgent: false,
            RequestsFromSourceInWindow: 1));

        Assert.Equal(DeliberationScore.InteractiveSubmission, score);
    }

    [Fact]
    public void Independent_signals_add_up_and_the_total_is_capped()
    {
        var everything = DeliberationScore.Compute(new DeliberationSignals(true, true, true, true, true, true, 1));

        Assert.Equal(1, everything);
        Assert.True(everything <= 1);
    }

    [Fact]
    public void Volume_without_an_interactive_submission_subtracts_from_deliberation()
    {
        var quiet = DeliberationScore.Compute(new DeliberationSignals(false, false, false, false, true, false, 1));
        var flood = DeliberationScore.Compute(new DeliberationSignals(false, false, false, false, true, false, 400));

        Assert.True(flood < quiet);
        Assert.Equal(0, flood);
    }

    [Fact]
    public void A_person_who_retries_is_not_penalised_for_volume()
    {
        var single = DeliberationScore.Compute(new DeliberationSignals(true, false, false, false, false, false, 1));
        var retried = DeliberationScore.Compute(new DeliberationSignals(true, false, false, false, false, false, 400));

        Assert.Equal(single, retried);
    }

    [Fact]
    public void The_threshold_rises_with_a_noisy_source_and_with_a_shared_address()
    {
        var clean = AdaptiveThresholdPolicy.For(SourceReputationTier.Unknown, false);
        var noisy = AdaptiveThresholdPolicy.For(SourceReputationTier.Automated, false);
        var shared = AdaptiveThresholdPolicy.For(SourceReputationTier.Unknown, true);

        Assert.True(noisy.MinimumDeliberation > clean.MinimumDeliberation);
        Assert.True(shared.MinimumDeliberation > clean.MinimumDeliberation);
        Assert.True(AdaptiveThresholdPolicy.For(SourceReputationTier.Deliberate, false).MinimumDeliberation <
                    clean.MinimumDeliberation);
    }

    [Fact]
    public void A_single_deliberate_use_from_a_clean_source_reaches_critical_in_one_hit()
    {
        var correlator = new IncidentCorrelator(CorrelationRuleCatalogue.Rules);

        var decision = correlator.Evaluate(Input(confidence: 0.95, deliberation: 0.75));

        Assert.Equal(IncidentSeverity.Critical, decision.Severity);
        Assert.Contains(decision.Findings, finding => finding.Rule == "deliberate-spike");
    }

    [Fact]
    public void The_same_hit_on_a_shared_address_waits_for_corroboration()
    {
        var correlator = new IncidentCorrelator(CorrelationRuleCatalogue.Rules);

        var decision = correlator.Evaluate(Input(confidence: 0.95, deliberation: 0.75, shared: true));

        Assert.Equal(IncidentSeverity.High, decision.Severity);
        Assert.DoesNotContain(decision.Findings, finding => finding.Rule == "deliberate-spike");
    }

    [Fact]
    public void The_same_hit_on_a_scanner_address_waits_for_corroboration()
    {
        var correlator = new IncidentCorrelator(CorrelationRuleCatalogue.Rules);

        var decision = correlator.Evaluate(Input(confidence: 0.95, deliberation: 0.75, tier: SourceReputationTier.Automated));

        Assert.DoesNotContain(decision.Findings, finding => finding.Rule == "deliberate-spike");
    }

    [Fact]
    public void A_deliberate_hit_clears_the_bar_set_for_a_scanner_address_when_it_is_unlike_its_history()
    {
        var correlator = new IncidentCorrelator(CorrelationRuleCatalogue.Rules);

        var decision = correlator.Evaluate(Input(confidence: 0.95, deliberation: 0.9, tier: SourceReputationTier.Automated));

        Assert.Equal(IncidentSeverity.Critical, decision.Severity);
        Assert.Contains(decision.Findings, finding => finding.Rule == "deliberate-spike");
    }

    [Fact]
    public void A_hit_that_is_not_deliberate_never_fast_tracks()
    {
        var correlator = new IncidentCorrelator(CorrelationRuleCatalogue.Rules);

        var decision = correlator.Evaluate(Input(
            confidence: 0.99,
            deliberation: 0.9,
            classification: HitClassification.AutomatedScan));

        Assert.DoesNotContain(decision.Findings, finding => finding.Rule == "deliberate-spike");
        Assert.Equal(IncidentSeverity.Medium, decision.Severity);
    }

    [Fact]
    public void A_suppressed_hit_never_escalates()
    {
        var correlator = new IncidentCorrelator(CorrelationRuleCatalogue.Rules);

        var decision = correlator.Evaluate(Input(confidence: 0.95, deliberation: 0.9, suppressed: true));

        Assert.DoesNotContain(decision.Findings, finding => finding.Rule == "deliberate-spike");
        Assert.Equal(IncidentSeverity.Medium, decision.Severity);
    }

    [Fact]
    public void A_modest_flood_is_recorded_and_a_large_one_raises_the_case()
    {
        var correlator = new IncidentCorrelator(CorrelationRuleCatalogue.Rules);

        var modest = correlator.Evaluate(Input(0.4, 0, suppressedHits: 5, classification: HitClassification.AutomatedScan));
        var large = correlator.Evaluate(Input(0.4, 0, suppressedHits: 25, classification: HitClassification.AutomatedScan));

        Assert.Contains(modest.Findings, finding => finding.Rule == "source-flood" && finding.EscalateTo is null);
        Assert.Equal(IncidentSeverity.Medium, modest.Severity);
        Assert.Contains(large.Findings, finding => finding.Rule == "source-flood" && finding.EscalateTo == IncidentSeverity.High);
        Assert.Equal(IncidentSeverity.High, large.Severity);
    }

    [Fact]
    public void Every_rule_in_the_catalogue_has_a_window_and_an_effect_written_down()
    {
        Assert.All(CorrelationRuleCatalogue.All, info =>
        {
            Assert.False(string.IsNullOrWhiteSpace(info.Window));
            Assert.False(string.IsNullOrWhiteSpace(info.Escalation));
            Assert.False(string.IsNullOrWhiteSpace(info.Description));
        });

        Assert.Contains(CorrelationRuleCatalogue.All, info => info.Rule.Name == "deliberate-spike");
        Assert.Contains(CorrelationRuleCatalogue.All, info => info.Rule.Name == "shared-source-attribution");
        Assert.Contains(CorrelationRuleCatalogue.All, info => info.Rule.Name == "source-flood");
    }
}
