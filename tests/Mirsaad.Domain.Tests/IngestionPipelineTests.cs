using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Mirsaad.Domain.Common;
using Mirsaad.Domain.Detection;
using Mirsaad.Domain.Detection.Ingest;
using Mirsaad.Domain.Incidents;
using Mirsaad.Domain.Sources;
using Mirsaad.Domain.Tokens;
using Mirsaad.Infrastructure.Composition;
using Mirsaad.Infrastructure.Configuration;
using Mirsaad.Infrastructure.Data;
using Mirsaad.Infrastructure.Evidence;

namespace Mirsaad.Domain.Tests;

/// <summary>
/// The pipeline end to end against a real database, because the source model only earns its keep if
/// the ingestion path actually consults it.
/// </summary>
public sealed class IngestionPipelineTests
{
    private static readonly DateTime Now = new(2026, 12, 9, 10, 0, 0, DateTimeKind.Utc);
    private const string Pepper = "pipeline-test-pepper";
    private const string SigningKey = "pipeline-test-signing-key";

    private sealed class FixedClock(DateTime now) : IClock
    {
        public DateTime UtcNow { get; } = now;
    }

    private static MirsaadDbContext Context(SqliteConnection connection) =>
        new(new DbContextOptionsBuilder<MirsaadDbContext>().UseSqlite(connection).Options);

    private static async Task<(SqliteConnection Connection, MirsaadDbContext Db, MirsaadPipeline Pipeline, Honeytoken Token)> EstateAsync(
        TokenKind kind = TokenKind.DecoyServiceEndpoint,
        IncidentSeverity severity = IncidentSeverity.High)
    {
        var connection = new SqliteConnection("DataSource=:memory:");
        await connection.OpenAsync();

        var db = Context(connection);
        await db.Database.EnsureCreatedAsync();

        var credential = new CredentialFactory().Generate(kind, Pepper, Guid.NewGuid());
        var token = new Honeytoken(Guid.NewGuid(), Guid.NewGuid(), kind, $"planted {kind}", credential, severity);
        token.Arm(Now.AddDays(-40));
        db.Tokens.Add(token);
        await db.SaveChangesAsync();

        var options = new MirsaadOptions { TokenPepper = Pepper, CaseSigningKey = SigningKey };
        var pipeline = MirsaadPipeline.Create(db, options, new FixedClock(Now), new NullLiveNotifier());

        return (connection, db, pipeline, token);
    }

    private static NormalizedHit DecoyLogin(Honeytoken token, string ip, string agent, DateTime at, string path = "login") =>
        new(
            HitSourceKind.DecoyEndpoint,
            null,
            token.Tag,
            ip,
            agent,
            "POST",
            $"/d/{token.Tag}/{path}",
            at,
            null,
            $"{{\"ip\":\"{ip}\"}}",
            "credentials submitted to the decoy login form");

    private static NormalizedHit AwsUse(Honeytoken token, string ip, string agent, DateTime at, string eventId) =>
        new(
            HitSourceKind.Webhook,
            token.PublicIdentifier,
            null,
            ip,
            agent,
            "POST",
            "/sts/GetCallerIdentity",
            at,
            eventId,
            "{\"eventName\":\"GetCallerIdentity\"}",
            "GetCallerIdentity on sts");

    [Fact]
    public async Task A_single_deliberate_use_from_a_clean_source_reaches_critical_on_its_own()
    {
        var (connection, db, pipeline, token) = await EstateAsync();
        await using var _ = connection;
        await using var __ = db;

        var outcome = await pipeline.Ingestion.IngestAsync(
            DecoyLogin(token, "203.0.113.47", "Mozilla/5.0 (Windows NT 10.0) Chrome/120.0 Safari/537.36", Now));

        Assert.True(outcome.Accepted);
        Assert.Equal("Critical", outcome.Severity);
        Assert.Equal("Unknown", outcome.Reputation);
        Assert.True(outcome.IncidentOpened);
    }

    [Fact]
    public async Task A_scanner_sweep_produces_one_case_and_a_suppressed_count_rather_than_thirty_cases()
    {
        var (connection, db, pipeline, token) = await EstateAsync(TokenKind.AwsAccessKey);
        await using var _ = connection;
        await using var __ = db;

        for (var i = 0; i < 30; i++)
        {
            var outcome = await pipeline.Ingestion.IngestAsync(
                AwsUse(token, "198.51.100.20", "masscan/1.3", Now.AddSeconds(i * 4), $"evt-{i}"));

            Assert.True(outcome.Accepted);
        }

        Assert.Equal(1, await db.Incidents.CountAsync());
        Assert.Equal(30, await db.Hits.CountAsync());

        var profile = await db.SourceProfiles.SingleAsync();
        Assert.True(profile.SuppressedHits > 0);
        Assert.Equal(SourceReputationTier.Automated, profile.TierAt(Now));
    }

    [Fact]
    public async Task Two_subscribers_behind_one_carrier_address_get_two_cases()
    {
        var (connection, db, pipeline, token) = await EstateAsync();
        await using var _ = connection;
        await using var __ = db;

        var chrome = await pipeline.Ingestion.IngestAsync(
            DecoyLogin(token, "100.64.12.9", "Mozilla/5.0 (Windows NT 10.0) Chrome/120.0 Safari/537.36", Now));
        var firefox = await pipeline.Ingestion.IngestAsync(
            DecoyLogin(token, "100.64.12.9", "Mozilla/5.0 (X11; Linux) Firefox/121.0", Now.AddMinutes(2)));

        Assert.True(chrome.IncidentOpened);
        Assert.True(firefox.IncidentOpened);
        Assert.NotEqual(chrome.IncidentId, firefox.IncidentId);
        Assert.NotEqual(chrome.CaseKey, firefox.CaseKey);
        Assert.Equal(2, await db.Incidents.CountAsync());
    }

    [Fact]
    public async Task One_actor_on_a_dedicated_address_stays_in_one_case()
    {
        var (connection, db, pipeline, token) = await EstateAsync();
        await using var _ = connection;
        await using var __ = db;

        var first = await pipeline.Ingestion.IngestAsync(
            DecoyLogin(token, "203.0.113.47", "Mozilla/5.0 (Windows NT 10.0) Chrome/120.0 Safari/537.36", Now));
        var second = await pipeline.Ingestion.IngestAsync(
            DecoyLogin(token, "203.0.113.47", "Mozilla/5.0 (Windows NT 10.0) Chrome/120.0 Safari/537.36", Now.AddMinutes(2)));

        Assert.Equal(first.IncidentId, second.IncidentId);
        Assert.False(second.IncidentOpened);
        Assert.Equal(1, await db.Incidents.CountAsync());
    }

    [Fact]
    public async Task A_sealed_case_is_not_extended_by_a_later_hit()
    {
        var (connection, db, pipeline, token) = await EstateAsync();
        await using var _ = connection;
        await using var __ = db;

        var first = await pipeline.Ingestion.IngestAsync(
            DecoyLogin(token, "203.0.113.47", "Mozilla/5.0 (Windows NT 10.0) Chrome/120.0 Safari/537.36", Now));

        var incident = await db.Incidents.FirstAsync(i => i.Id == first.IncidentId);
        incident.Transition(IncidentStatus.Contained, IncidentReasonCode.ManualContainment, Now, "analyst");
        await db.SaveChangesAsync();

        var sealer = new CaseSealer(db, new MirsaadOptions { CaseSigningKey = SigningKey }, new FixedClock(Now));
        await sealer.SealAsync(incident);
        var sealedCount = await db.EvidenceItems.CountAsync(e => e.IncidentId == incident.Id);

        var later = await pipeline.Ingestion.IngestAsync(
            DecoyLogin(token, "203.0.113.47", "Mozilla/5.0 (Windows NT 10.0) Chrome/120.0 Safari/537.36", Now.AddHours(1)));

        Assert.True(later.IncidentOpened);
        Assert.NotEqual(first.IncidentId, later.IncidentId);
        Assert.Equal(sealedCount, await db.EvidenceItems.CountAsync(e => e.IncidentId == incident.Id));

        var stored = await db.Incidents.FirstAsync(i => i.Id == incident.Id);
        var verification = await sealer.VerifyAsync(stored);
        Assert.True(verification.Intact);
    }

    [Fact]
    public async Task A_scanner_that_finally_submits_a_login_is_classified_as_use_not_noise()
    {
        var (connection, db, pipeline, token) = await EstateAsync(TokenKind.AwsAccessKey);
        await using var _ = connection;
        await using var __ = db;

        for (var i = 0; i < 6; i++)
        {
            await pipeline.Ingestion.IngestAsync(
                AwsUse(token, "198.51.100.20", "masscan/1.3", Now.AddSeconds(i * 4), $"evt-{i}"));
        }

        var profile = await db.SourceProfiles.SingleAsync();
        Assert.Equal(SourceReputationTier.Automated, profile.TierAt(Now));

        var login = await pipeline.Ingestion.IngestAsync(
            DecoyLogin(token, "198.51.100.20", "Mozilla/5.0 (Windows NT 10.0) Chrome/120.0 Safari/537.36", Now.AddMinutes(1)));

        Assert.True(login.Accepted);
        Assert.False(login.Throttled);
        Assert.Equal("Critical", login.Severity);
    }
}
