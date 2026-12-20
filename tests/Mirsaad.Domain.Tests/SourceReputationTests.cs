using Mirsaad.Domain.Detection;
using Mirsaad.Domain.Detection.Classification;
using Mirsaad.Domain.Incidents;
using Mirsaad.Domain.Sources;

namespace Mirsaad.Domain.Tests;

public sealed class SourceReputationTests
{
    private static readonly DateTime Now = new(2026, 12, 9, 10, 0, 0, DateTimeKind.Utc);
    private static readonly Guid TokenA = Guid.Parse("11111111-1111-1111-1111-111111111111");
    private static readonly Guid TokenB = Guid.Parse("22222222-2222-2222-2222-222222222222");
    private static readonly Guid Campaign = Guid.Parse("33333333-3333-3333-3333-333333333333");

    private static SourceProfile Profile(string address = "203.0.113.47") =>
        new(SourceAddress.Parse(address), Now);

    private static SourceObservation Scan(string agent = "masscan/1.3", Guid? token = null, Guid? campaign = null) =>
        SourceReputation.Observe(
            SourceAddress.Parse("203.0.113.47"),
            token ?? TokenA,
            campaign ?? Campaign,
            agent,
            HitClassification.AutomatedScan,
            false,
            0,
            Now);

    [Fact]
    public void An_address_is_normalised_and_placed_in_its_prefix()
    {
        var address = SourceAddress.Parse("203.0.113.47");

        Assert.Equal(SourceFamily.V4, address.Family);
        Assert.Equal("203.0.113.0/24", address.Prefix);
        Assert.True(address.SharesPrefixWith(SourceAddress.Parse("203.0.113.9")));
        Assert.False(address.SharesPrefixWith(SourceAddress.Parse("198.51.100.9")));
        Assert.False(address.SharedByDesign);
    }

    [Fact]
    public void A_carrier_nat_address_is_marked_shared_before_anything_is_observed()
    {
        var address = SourceAddress.Parse("100.64.12.9");

        Assert.True(address.CarrierGradeNat);
        Assert.True(address.SharedByDesign);
        Assert.Contains("carrier-grade NAT", address.SharedReason);
    }

    [Fact]
    public void An_unparseable_address_keeps_the_text_it_arrived_with()
    {
        var address = SourceAddress.Parse("  not-an-address ");

        Assert.False(address.Parsed);
        Assert.Equal("not-an-address", address.Address);
        Assert.Equal("unknown", address.Prefix);
    }

    [Fact]
    public void An_ipv6_address_is_placed_in_a_sixty_four()
    {
        var address = SourceAddress.Parse("2001:db8:1234:5678:9abc:def0:1234:5678");

        Assert.Equal(SourceFamily.V6, address.Family);
        Assert.Equal("2001:0db8:1234:5678::/64", address.Prefix);
    }

    [Fact]
    public void A_weight_halves_every_half_life_and_never_grows_on_a_backwards_clock()
    {
        Assert.Equal(2, SourceReputation.Decay(4, Now, Now.AddHours(24)), 6);
        Assert.Equal(1, SourceReputation.Decay(4, Now, Now.AddHours(48)), 6);
        Assert.Equal(4, SourceReputation.Decay(4, Now, Now.AddHours(-3)), 6);
        Assert.Equal(0, SourceReputation.Decay(0, Now, Now.AddHours(48)), 6);
    }

    [Fact]
    public void Three_scanner_hits_make_a_source_automated_and_one_interactive_use_undoes_it()
    {
        var profile = Profile();
        profile.Observe(Scan(), Now);
        profile.Observe(Scan(), Now);
        profile.Observe(Scan(), Now);

        Assert.Equal(SourceReputationTier.Automated, profile.TierAt(Now));

        profile.Observe(
            SourceReputation.Observe(
                SourceAddress.Parse("203.0.113.47"),
                TokenA,
                Campaign,
                "Mozilla/5.0 Chrome/120.0 Safari/537.36",
                HitClassification.CredentialMisuse,
                true,
                0.75,
                Now),
            Now);

        Assert.Equal(SourceReputationTier.Mixed, profile.TierAt(Now));
    }

    [Fact]
    public void An_automated_source_has_its_confidence_capped_and_its_escalation_suppressed()
    {
        var profile = Profile();
        profile.Observe(Scan(), Now);
        profile.Observe(Scan(), Now);
        profile.Observe(Scan(), Now);

        var assessment = SourceReputation.Assess(profile.SnapshotAt(Now));

        Assert.True(assessment.SuppressEscalation);
        Assert.Equal(0.45, assessment.ConfidenceCeiling);

        var verdict = SourceReputation.Apply(
            ClassificationResult.Of(HitClassification.AutomatedScan, 0.63, "user agent identifies a known scanner"),
            assessment,
            currentHitDeliberate: false);

        Assert.Equal(0.45, verdict.Confidence);
        Assert.Contains(verdict.Reasons, reason => reason.Contains("capped"));
    }

    [Fact]
    public void A_scanner_address_that_submits_a_login_is_not_capped()
    {
        var profile = Profile();
        profile.Observe(Scan(), Now);
        profile.Observe(Scan(), Now);
        profile.Observe(Scan(), Now);

        var assessment = SourceReputation.Assess(profile.SnapshotAt(Now));
        var verdict = SourceReputation.Apply(
            ClassificationResult.Of(HitClassification.CredentialMisuse, 0.95, "credentials were submitted"),
            assessment,
            currentHitDeliberate: true);

        Assert.Equal(0.95, verdict.Confidence);
        Assert.DoesNotContain(verdict.Reasons, reason => reason.Contains("capped"));
    }

    [Fact]
    public void A_source_with_no_history_has_its_verdict_taken_at_face_value()
    {
        var assessment = SourceReputation.Assess(SourceReputationSnapshot.Empty("198.51.100.4"));
        var verdict = SourceReputation.Apply(
            ClassificationResult.Of(HitClassification.CredentialMisuse, 0.88, "planted credential used"),
            assessment,
            currentHitDeliberate: true);

        Assert.Equal(SourceReputationTier.Unknown, assessment.Tier);
        Assert.False(assessment.SuppressEscalation);
        Assert.Equal(0.88, verdict.Confidence);
    }

    [Fact]
    public void Scanner_weight_decays_so_a_quiet_source_stops_being_automated()
    {
        var profile = Profile();
        profile.Observe(Scan(), Now);
        profile.Observe(Scan(), Now);
        profile.Observe(Scan(), Now);

        Assert.Equal(SourceReputationTier.Automated, profile.TierAt(Now));
        Assert.True(profile.ScannerScoreAt(Now.AddDays(30)) < 0.01);
    }

    [Fact]
    public void The_profile_reports_which_identities_a_hit_introduced()
    {
        var profile = Profile();

        var first = profile.Observe(Scan(), Now);
        var same = profile.Observe(Scan(), Now);
        var other = profile.Observe(Scan(agent: "curl/8.4.0", token: TokenB), Now);

        Assert.True(first.NewToken);
        Assert.True(first.NewAgent);
        Assert.False(same.NewToken);
        Assert.False(same.NewAgent);
        Assert.True(other.NewToken);
        Assert.True(other.NewAgent);
        Assert.Equal(2, profile.Tokens.Count);
    }

    [Fact]
    public void An_automated_source_gets_a_small_budget_and_a_source_with_history_a_large_one()
    {
        Assert.True(SourceRateLimit.CapacityFor(SourceReputationTier.Automated) <
                    SourceRateLimit.CapacityFor(SourceReputationTier.Unknown));
        Assert.True(SourceRateLimit.CapacityFor(SourceReputationTier.Unknown) <
                    SourceRateLimit.CapacityFor(SourceReputationTier.Mixed));
    }

    [Fact]
    public void A_budget_stops_escalation_but_a_deliberate_hit_always_gets_through()
    {
        var profile = Profile();
        var capacity = SourceRateLimit.CapacityFor(SourceReputationTier.Unknown);

        for (var i = 0; i < capacity; i++)
        {
            Assert.True(SourceRateLimit.Evaluate(profile, SourceReputationTier.Unknown, false, Now).Admitted);
        }

        var refused = SourceRateLimit.Evaluate(profile, SourceReputationTier.Unknown, false, Now);
        Assert.False(refused.Admitted);
        Assert.Equal(1, refused.SuppressedInWindow);

        var deliberate = SourceRateLimit.Evaluate(profile, SourceReputationTier.Unknown, true, Now);
        Assert.True(deliberate.Admitted);
        Assert.True(deliberate.MustAdmit);
    }

    [Fact]
    public void The_budget_refills_when_the_window_rolls_over()
    {
        var profile = Profile();
        var capacity = SourceRateLimit.CapacityFor(SourceReputationTier.Automated);

        for (var i = 0; i < capacity; i++)
        {
            SourceRateLimit.Evaluate(profile, SourceReputationTier.Automated, false, Now);
        }

        Assert.False(SourceRateLimit.Evaluate(profile, SourceReputationTier.Automated, false, Now).Admitted);
        Assert.True(SourceRateLimit
            .Evaluate(profile, SourceReputationTier.Automated, false, Now.Add(SourceRateLimit.Window))
            .Admitted);
    }
}
