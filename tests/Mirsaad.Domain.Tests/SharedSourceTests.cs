using Mirsaad.Domain.Correlation;
using Mirsaad.Domain.Detection;
using Mirsaad.Domain.Incidents;
using Mirsaad.Domain.Sources;

namespace Mirsaad.Domain.Tests;

public sealed class SharedSourceTests
{
    private static readonly DateTime Now = new(2026, 12, 9, 10, 0, 0, DateTimeKind.Utc);
    private static readonly Guid CampaignA = Guid.Parse("aaaaaaaa-1111-1111-1111-111111111111");
    private static readonly Guid CampaignB = Guid.Parse("bbbbbbbb-2222-2222-2222-222222222222");

    private static SourceProfile Profile(string address) => new(SourceAddress.Parse(address), Now);

    private static void Watch(SourceProfile profile, string address, Guid token, Guid campaign, string? agent, bool interactive)
    {
        profile.Observe(
            SourceReputation.Observe(
                SourceAddress.Parse(address),
                token,
                campaign,
                agent,
                interactive ? HitClassification.CredentialMisuse : HitClassification.AutomatedScan,
                interactive,
                interactive ? 0.75 : 0,
                Now),
            Now);
    }

    [Fact]
    public void A_carrier_nat_address_is_shared_before_any_behaviour_is_seen()
    {
        var profile = Profile("100.64.12.9");

        var assessment = SharedSourceDetector.Assess(profile.SnapshotAt(Now), 1, false);

        Assert.True(assessment.Shared);
        Assert.Contains("carrier-grade NAT", assessment.Reason);
        Assert.True(assessment.Confidence >= 0.9);
    }

    [Fact]
    public void Two_interactive_user_agents_on_a_gateway_make_it_shared()
    {
        var profile = Profile("10.20.0.5");
        Watch(profile, "10.20.0.5", Guid.NewGuid(), CampaignA, "Mozilla/5.0 Chrome/120.0 Safari/537.36", true);
        Watch(profile, "10.20.0.5", Guid.NewGuid(), CampaignA, "Mozilla/5.0 Firefox/121.0 Safari/537.36", true);

        var assessment = SharedSourceDetector.Assess(profile.SnapshotAt(Now), 2, true);

        Assert.True(assessment.Shared);
        Assert.Contains("VPN concentrator", assessment.Reason);
    }

    [Fact]
    public void Three_user_agents_across_two_campaigns_is_a_pool_not_a_person()
    {
        var profile = Profile("198.51.100.7");
        Watch(profile, "198.51.100.7", Guid.NewGuid(), CampaignA, "curl/8.4.0", false);
        Watch(profile, "198.51.100.7", Guid.NewGuid(), CampaignB, "python-requests/2.31", false);
        Watch(profile, "198.51.100.7", Guid.NewGuid(), CampaignB, "go-http-client/1.1", false);

        var assessment = SharedSourceDetector.Assess(profile.SnapshotAt(Now), 3, false);

        Assert.True(assessment.Shared);
        Assert.Contains("proxy pool or a shared build runner", assessment.Reason);
    }

    [Fact]
    public void A_burst_of_automated_hits_on_several_tokens_is_a_build_runner()
    {
        var profile = Profile("192.0.2.44");
        var second = Guid.NewGuid();
        for (var i = 0; i < 8; i++)
        {
            Watch(profile, "192.0.2.44", i % 2 == 0 ? Guid.NewGuid() : second, CampaignA, "aws-cli/2.15.0", false);
        }

        var assessment = SharedSourceDetector.Assess(profile.SnapshotAt(Now), 7, false);

        Assert.True(assessment.Shared);
        Assert.Contains("shared build runner", assessment.Reason);
    }

    [Fact]
    public void One_person_on_one_address_is_not_shared()
    {
        var profile = Profile("203.0.113.47");
        Watch(profile, "203.0.113.47", Guid.NewGuid(), CampaignA, "Mozilla/5.0 Chrome/120.0 Safari/537.36", true);

        var assessment = SharedSourceDetector.Assess(profile.SnapshotAt(Now), 1, true);

        Assert.False(assessment.Shared);
    }

    [Fact]
    public void A_dedicated_address_keys_a_case_on_the_address_alone()
    {
        var address = SourceAddress.Parse("203.0.113.47");
        var attribution = SourceAttributionPolicy.Derive(address, SharedSourceAssessment.Single(), "curl/8.4.0", false);

        Assert.Equal("src:203.0.113.47", attribution.CaseKey);
        Assert.False(attribution.Shared);
    }

    [Fact]
    public void A_shared_address_keys_a_case_on_the_address_and_the_best_available_discriminator()
    {
        var address = SourceAddress.Parse("100.64.12.9");
        var sharing = SharedSourceDetector.Assess(SourceReputationSnapshot.Empty("100.64.12.9"), 1, true);

        var chrome = SourceAttributionPolicy.Derive(address, sharing, "Mozilla/5.0 Chrome/120.0 Safari/537.36", true);
        var curl = SourceAttributionPolicy.Derive(address, sharing, "curl/8.4.0", false);

        Assert.True(chrome.Shared);
        Assert.NotEqual(chrome.CaseKey, curl.CaseKey);
        Assert.Equal("src:100.64.12.9|browser-chrome|interactive", chrome.CaseKey);
    }

    [Theory]
    [InlineData("Mozilla/5.0 (Windows NT 10.0) AppleWebKit/537.36 Chrome/120.0 Safari/537.36", "browser-chrome")]
    [InlineData("Mozilla/5.0 (X11; Linux) Gecko/20100101 Firefox/121.0", "browser-firefox")]
    [InlineData("masscan/1.3", "scanner")]
    [InlineData("python-requests/2.31.0", "python")]
    [InlineData("curl/8.4.0", "curl")]
    [InlineData("Boto3/1.34.0 Python/3.12", "aws-cli")]
    [InlineData("", "unknown")]
    public void A_user_agent_reduces_to_a_tool_family(string agent, string family)
    {
        Assert.Equal(family, SourceAttributionPolicy.AgentFamily(agent));
    }

    [Fact]
    public void Two_campaigns_through_a_shared_address_do_not_make_a_case_critical()
    {
        var correlator = new IncidentCorrelator(CorrelationRuleCatalogue.Rules);
        var hit = new HitRecord(Guid.NewGuid(), Guid.NewGuid(), CampaignA, "100.64.12.9", Now,
            IncidentSeverity.Medium, HitClassification.AutomatedScan, "GET", "/d/abc");
        var history = new[]
        {
            new HitRecord(Guid.NewGuid(), Guid.NewGuid(), CampaignB, "100.64.12.9", Now.AddMinutes(-5),
                IncidentSeverity.Medium, HitClassification.AutomatedScan, "GET", "/d/def")
        };

        var shared = correlator.Evaluate(new CorrelationInput(
            hit, history, [], null, null, false,
            new SourceContext(SourceReputationTier.Unknown, true, "carrier-grade NAT", 0, 0.4, false, 0, "src:100.64.12.9|scanner|automated")));

        Assert.Equal(IncidentSeverity.Medium, shared.Severity);
        Assert.Contains(shared.Findings, finding => finding.Rule == "shared-source-attribution");
        Assert.Contains(shared.Findings, finding => finding.Rule == "cross-campaign" && finding.EscalateTo is null);
    }

    [Fact]
    public void The_same_two_campaigns_through_a_dedicated_address_are_still_critical()
    {
        var correlator = new IncidentCorrelator(CorrelationRuleCatalogue.Rules);
        var hit = new HitRecord(Guid.NewGuid(), Guid.NewGuid(), CampaignA, "203.0.113.47", Now,
            IncidentSeverity.Medium, HitClassification.AutomatedScan, "GET", "/d/abc");
        var history = new[]
        {
            new HitRecord(Guid.NewGuid(), Guid.NewGuid(), CampaignB, "203.0.113.47", Now.AddMinutes(-5),
                IncidentSeverity.Medium, HitClassification.AutomatedScan, "GET", "/d/def")
        };

        var decision = correlator.Evaluate(new CorrelationInput(hit, history, [], null, null, false));

        Assert.Equal(IncidentSeverity.Critical, decision.Severity);
    }

    [Fact]
    public void A_shared_address_does_not_link_two_tokens_into_one_high_case()
    {
        var correlator = new IncidentCorrelator(CorrelationRuleCatalogue.Rules);
        var hit = new HitRecord(Guid.NewGuid(), Guid.NewGuid(), CampaignA, "100.64.12.9", Now,
            IncidentSeverity.Low, HitClassification.AutomatedScan, "GET", "/d/abc");
        var history = new[]
        {
            new HitRecord(Guid.NewGuid(), Guid.NewGuid(), CampaignA, "100.64.12.9", Now.AddMinutes(-5),
                IncidentSeverity.Low, HitClassification.AutomatedScan, "GET", "/d/def")
        };

        var decision = correlator.Evaluate(new CorrelationInput(
            hit, history, [], null, null, false,
            new SourceContext(SourceReputationTier.Unknown, true, "carrier-grade NAT", 0, 0.4, false, 0, "src:100.64.12.9|scanner|automated")));

        Assert.Equal(IncidentSeverity.Low, decision.Severity);
        Assert.Contains(decision.Findings, finding => finding.Rule == "same-source-across-tokens" && finding.EscalateTo is null);
    }
}
