using Mirsaad.Domain.Common;
using Mirsaad.Domain.Correlation;
using Mirsaad.Domain.Detection;
using Mirsaad.Domain.Detection.Classification;
using Mirsaad.Domain.Detection.Ingest;
using Mirsaad.Domain.Evidence;
using Mirsaad.Domain.Identity;
using Mirsaad.Domain.Incidents;
using Mirsaad.Domain.Playbooks;
using Mirsaad.Domain.Reporting;
using Mirsaad.Domain.Tokens;

namespace Mirsaad.Domain.Tests;

public sealed class DetectionTests
{
    private static readonly DateTime Now = new(2026, 12, 9, 10, 0, 0, DateTimeKind.Utc);

    private static HitSignals Signals(
        HitSourceKind source = HitSourceKind.Webhook,
        TokenKind kind = TokenKind.AwsAccessKey,
        string method = "POST",
        string path = "/sts/GetCallerIdentity",
        string? userAgent = "Boto3/1.34.0",
        bool isInternal = false,
        int requests = 1) =>
        new(source, kind, method, path, userAgent, "203.0.113.47", isInternal, requests, Now);

    [Fact]
    public void A_scanner_user_agent_is_classified_as_an_automated_scan()
    {
        var classifier = new HitClassifier(ClassificationRuleCatalogue.Rules);

        var result = classifier.Classify(Signals(userAgent: "masscan/1.3", kind: TokenKind.DecoyServiceEndpoint, path: "/d/abc"));

        Assert.Equal(HitClassification.AutomatedScan, result.Classification);
        Assert.InRange(result.Confidence, 0.5, 0.7);
    }

    [Fact]
    public void An_internal_source_outranks_a_scanner_verdict()
    {
        var classifier = new HitClassifier(ClassificationRuleCatalogue.Rules);

        var result = classifier.Classify(Signals(isInternal: true, userAgent: "masscan/1.3"));

        Assert.Equal(HitClassification.InsiderRisk, result.Classification);
    }

    [Fact]
    public void A_submitted_decoy_login_is_credential_misuse_with_the_highest_confidence()
    {
        var classifier = new HitClassifier(ClassificationRuleCatalogue.Rules);

        var result = classifier.Classify(Signals(
            source: HitSourceKind.DecoyEndpoint,
            kind: TokenKind.DecoyServiceEndpoint,
            method: "POST",
            path: "/d/abc/login"));

        Assert.Equal(HitClassification.CredentialMisuse, result.Classification);
        Assert.True(result.Confidence >= 0.95);
    }

    [Fact]
    public void A_beacon_fetch_is_a_document_access()
    {
        var classifier = new HitClassifier(ClassificationRuleCatalogue.Rules);

        var result = classifier.Classify(Signals(source: HitSourceKind.CanaryBeacon, kind: TokenKind.CanaryDocument, method: "GET", path: "/b/abc.gif"));

        Assert.Equal(HitClassification.DocumentAccess, result.Classification);
    }

    [Fact]
    public void A_hit_no_rule_understands_is_left_unclassified_rather_than_guessed()
    {
        var classifier = new HitClassifier(ClassificationRuleCatalogue.Rules);

        var result = classifier.Classify(Signals(source: HitSourceKind.Simulation, kind: TokenKind.CanaryDocument, method: "GET", path: "/simulate"));

        Assert.Equal(HitClassification.Unknown, result.Classification);
        Assert.NotEmpty(result.Reasons);
    }

    [Fact]
    public void A_noisy_source_raises_confidence_and_says_so()
    {
        var classifier = new HitClassifier(ClassificationRuleCatalogue.Rules);

        var quiet = classifier.Classify(Signals(isInternal: true, requests: 0));
        var noisy = classifier.Classify(Signals(isInternal: true, requests: 9));

        Assert.True(noisy.Confidence > quiet.Confidence);
        Assert.Contains(noisy.Reasons, reason => reason.Contains("requests"));
    }

    [Fact]
    public void A_signature_is_valid_for_the_body_and_timestamp_it_covers()
    {
        var verifier = new WebhookSignatureVerifier(TimeSpan.FromMinutes(5));
        var timestamp = new DateTimeOffset(Now).ToUnixTimeSeconds().ToString();
        var body = "{\"a\":1}";
        var signature = WebhookSignatureVerifier.Compute("secret", timestamp, body);

        Assert.True(verifier.Verify("secret", timestamp, body, signature, Now).Valid);
        Assert.False(verifier.Verify("secret", timestamp, "{\"a\":2}", signature, Now).Valid);
        Assert.False(verifier.Verify("another-secret", timestamp, body, signature, Now).Valid);
    }

    [Fact]
    public void A_signature_outside_the_window_is_refused()
    {
        var verifier = new WebhookSignatureVerifier(TimeSpan.FromMinutes(5));
        var timestamp = new DateTimeOffset(Now.AddMinutes(-9)).ToUnixTimeSeconds().ToString();
        var body = "{}";
        var signature = WebhookSignatureVerifier.Compute("secret", timestamp, body);

        var result = verifier.Verify("secret", timestamp, body, signature, Now);

        Assert.False(result.Valid);
        Assert.Contains("window", result.Reason);
    }

    [Fact]
    public void A_cloudtrail_event_is_normalised_to_the_key_it_used()
    {
        var normalizer = new AwsCloudTrailNormalizer();
        var payload = """
            {"eventID":"1","eventTime":"2026-12-09T09:00:00Z","eventSource":"s3.amazonaws.com",
             "eventName":"ListBuckets","sourceIPAddress":"198.51.100.9","userAgent":"Boto3/1.34.0",
             "userIdentity":{"accessKeyId":"AKIAAAAAAAAAAAAAAAAA"}}
            """;

        var hit = normalizer.Normalize(payload);

        Assert.NotNull(hit);
        Assert.Equal("AKIAAAAAAAAAAAAAAAAA", hit!.Credential);
        Assert.Equal("198.51.100.9", hit.SourceIp);
        Assert.Equal("1", hit.ExternalEventId);
    }

    [Fact]
    public void An_event_with_no_credential_is_not_a_hit()
    {
        var normalizer = new AwsCloudTrailNormalizer();

        Assert.Null(normalizer.Normalize("""{"eventName":"ListBuckets"}"""));
    }
}
