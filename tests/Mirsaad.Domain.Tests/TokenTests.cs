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

public sealed class TokenTests
{
    private const string Pepper = "test-pepper";

    [Fact]
    public void The_same_token_always_derives_the_same_tag()
    {
        var id = Guid.NewGuid();
        Assert.Equal(TokenTags.Create(Pepper, id), TokenTags.Create(Pepper, id));
    }

    [Fact]
    public void Different_peppers_produce_different_tags_for_the_same_token()
    {
        var id = Guid.NewGuid();
        Assert.NotEqual(TokenTags.Create(Pepper, id), TokenTags.Create("another-pepper", id));
    }

    [Fact]
    public void A_tag_is_well_formed_and_avoids_ambiguous_characters()
    {
        var tag = TokenTags.Create(Pepper, Guid.NewGuid());

        Assert.True(TokenTags.IsWellFormed(tag));
        Assert.DoesNotContain('I', tag);
        Assert.DoesNotContain('O', tag);
        Assert.DoesNotContain('0', tag);
        Assert.DoesNotContain('1', tag);
    }

    [Fact]
    public void A_tag_cannot_be_derived_without_a_pepper()
    {
        Assert.Throws<DomainException>(() => TokenTags.Create(" ", Guid.NewGuid()));
    }

    [Theory]
    [InlineData(TokenKind.AwsAccessKey)]
    [InlineData(TokenKind.DatabaseCredential)]
    [InlineData(TokenKind.ApiBearerToken)]
    [InlineData(TokenKind.SshPrivateKey)]
    [InlineData(TokenKind.CanaryDocument)]
    [InlineData(TokenKind.DecoyServiceEndpoint)]
    public async Task Every_generated_credential_can_be_recognised_back_to_its_token(TokenKind kind)
    {
        var tokenId = Guid.NewGuid();
        var credential = new CredentialFactory().Generate(kind, Pepper, tokenId);
        var lookup = new FakeLookup(new Dictionary<string, Guid>(StringComparer.OrdinalIgnoreCase)
        {
            [credential.Tag] = tokenId
        }, new Dictionary<string, Guid>(StringComparer.Ordinal)
        {
            [credential.Fingerprint] = tokenId
        });

        var recognizer = new CredentialRecognizer(lookup);
        var candidate = kind switch
        {
            TokenKind.AwsAccessKey => "AKIA" + credential.Tag,
            TokenKind.DatabaseCredential => "svc_" + credential.Tag.ToLowerInvariant(),
            TokenKind.ApiBearerToken => credential.Secret,
            TokenKind.SshPrivateKey => credential.Secret,
            TokenKind.CanaryDocument => credential.PublicIdentifier,
            TokenKind.DecoyServiceEndpoint => credential.PublicIdentifier,
            _ => credential.PublicIdentifier
        };

        var match = await recognizer.RecognizeAsync(candidate);

        Assert.NotNull(match);
        Assert.Equal(tokenId, match!.TokenId);
        Assert.Equal(kind, match.Kind);
    }

    [Fact]
    public async Task A_credential_that_is_not_ours_is_not_recognised()
    {
        var recognizer = new CredentialRecognizer(new FakeLookup([], []));

        Assert.Null(await recognizer.RecognizeAsync("AKIAAAAAAAAAAAAAAAAA"));
        Assert.Null(await recognizer.RecognizeAsync("correct-horse-battery-staple"));
        Assert.Null(await recognizer.RecognizeAsync(null));
    }

    [Fact]
    public void An_ssh_fingerprint_is_the_same_from_the_private_key_and_the_public_key()
    {
        using var rsa = System.Security.Cryptography.RSA.Create(2048);
        var privatePem = rsa.ExportRSAPrivateKeyPem();
        var fingerprint = SshKeyMaterial.FingerprintFromPrivateKeyPem(privatePem);

        Assert.StartsWith("SHA256:", fingerprint);
        Assert.Equal(fingerprint, SshKeyMaterial.FingerprintFromPrivateKeyPem(privatePem));
        Assert.Equal(fingerprint, SshKeyMaterial.FingerprintFromPublicKey(rsa.ExportSubjectPublicKeyInfo()));
    }

    [Fact]
    public void Arming_moves_a_draft_token_to_armed_once()
    {
        var token = NewToken();
        var at = DateTime.UtcNow;

        token.Arm(at);

        Assert.Equal(TokenStatus.Armed, token.Status);
        Assert.Equal(at, token.ArmedAt);
        Assert.Throws<DomainException>(() => token.Arm(at));
    }

    [Fact]
    public void A_quarantined_token_stops_detonating()
    {
        var token = NewToken();
        token.Arm(DateTime.UtcNow);
        token.RecordHit(DateTime.UtcNow);
        token.Quarantine("playbook", DateTime.UtcNow);

        Assert.Equal(TokenStatus.Quarantined, token.Status);
        Assert.Throws<DomainException>(() => token.RecordHit(DateTime.UtcNow));
    }

    [Fact]
    public void Dormancy_is_measured_from_arming_to_the_first_hit()
    {
        var token = NewToken();
        var armed = new DateTime(2026, 11, 1, 0, 0, 0, DateTimeKind.Utc);
        token.Arm(armed);
        token.RecordHit(armed.AddDays(12));

        Assert.Equal(12, token.DormancyDays);
    }

    private static Honeytoken NewToken()
    {
        var credential = new CredentialFactory().Generate(TokenKind.AwsAccessKey, Pepper, Guid.NewGuid());
        return new Honeytoken(Guid.NewGuid(), Guid.NewGuid(), TokenKind.AwsAccessKey, "key", credential, IncidentSeverity.High);
    }

    private sealed class FakeLookup : ITokenLookup
    {
        private readonly Dictionary<string, Guid> _tags;
        private readonly Dictionary<string, Guid> _fingerprints;

        public FakeLookup(Dictionary<string, Guid> tags, Dictionary<string, Guid> fingerprints)
        {
            _tags = tags;
            _fingerprints = fingerprints;
        }

        public Task<Guid?> FindByTagAsync(string tag, CancellationToken cancellationToken = default) =>
            Task.FromResult(_tags.TryGetValue(TokenTags.Normalise(tag), out var id) ? (Guid?)id : null);

        public Task<Guid?> FindByFingerprintAsync(string fingerprint, CancellationToken cancellationToken = default) =>
            Task.FromResult(_fingerprints.TryGetValue(fingerprint, out var id) ? (Guid?)id : null);
    }
}
