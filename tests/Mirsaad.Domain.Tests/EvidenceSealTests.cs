using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Mirsaad.Domain.Common;
using Mirsaad.Domain.Evidence;
using Mirsaad.Domain.Incidents;
using Mirsaad.Infrastructure.Configuration;
using Mirsaad.Infrastructure.Data;
using Mirsaad.Infrastructure.Evidence;

namespace Mirsaad.Domain.Tests;

public sealed class EvidenceSealTests
{
    private static readonly DateTime Now = new(2026, 12, 9, 10, 0, 0, DateTimeKind.Utc);
    private static readonly Guid CaseId = Guid.Parse("cccccccc-3333-3333-3333-333333333333");
    private const string Key = "case-key-for-tests";

    private sealed class FixedClock(DateTime now) : IClock
    {
        public DateTime UtcNow { get; } = now;
    }

    private static List<EvidenceLeaf> Leaves(params string[] contents) =>
        contents
            .Select((content, index) => new EvidenceLeaf(index, "hit-payload", content))
            .ToList();

    private static (EvidenceSeal Seal, CaseMetadata Metadata, List<EvidenceLeaf> Leaves) Sealed()
    {
        var leaves = Leaves("{\"a\":1}", "{\"a\":2}", "{\"a\":3}");
        var hashes = leaves
            .Select(leaf => EvidenceManifest.HashLeafOrdered(CaseId, leaf.Position, leaf.Kind, leaf.Content))
            .ToList();
        var contents = leaves
            .Select(leaf => EvidenceManifest.HashContent(CaseId, leaf.Kind, leaf.Content))
            .ToList();
        var root = EvidenceManifest.BuildRootOrdered(hashes);
        var metadata = new CaseMetadata("INC-2026-0001", "AWS access key detonated", "Critical", "Closed",
            Now.AddHours(-3), Now, 4, "two campaigns reached");
        var digest = EvidenceVerifier.SealedMetadataDigest(metadata);
        var seal = new EvidenceSeal(CaseId, root, EvidenceVerifier.Sign(root, digest, Key), digest, hashes, contents, Now);

        return (seal, metadata, leaves);
    }

    [Fact]
    public void Swapping_two_neighbouring_records_does_not_change_a_version_one_root()
    {
        var first = EvidenceManifest.HashLeaf("hit-payload", "{\"a\":1}");
        var second = EvidenceManifest.HashLeaf("hit-payload", "{\"a\":2}");
        var third = EvidenceManifest.HashLeaf("hit-payload", "{\"a\":3}");
        var fourth = EvidenceManifest.HashLeaf("hit-payload", "{\"a\":4}");

        Assert.Equal(
            EvidenceManifest.BuildRoot([first, second, third, fourth]),
            EvidenceManifest.BuildRoot([second, first, third, fourth]));

        Assert.True(EvidenceManifest.Verify(
            second,
            EvidenceManifest.BuildProof([second, first, third, fourth], 0),
            EvidenceManifest.BuildRoot([first, second, third, fourth])));
    }

    [Fact]
    public void Swapping_two_neighbouring_records_does_change_a_version_two_root()
    {
        var leaves = Leaves("{\"a\":1}", "{\"a\":2}", "{\"a\":3}", "{\"a\":4}");
        var hashes = leaves
            .Select(leaf => EvidenceManifest.HashLeafOrdered(CaseId, leaf.Position, leaf.Kind, leaf.Content))
            .ToList();
        var swapped = new List<string> { hashes[1], hashes[0], hashes[2], hashes[3] };

        Assert.NotEqual(EvidenceManifest.BuildRootOrdered(hashes), EvidenceManifest.BuildRootOrdered(swapped));
    }

    [Fact]
    public void A_leaf_cannot_be_moved_to_another_position_and_still_verify()
    {
        var leaves = Leaves("{\"a\":1}", "{\"a\":2}", "{\"a\":3}");
        var hashes = leaves
            .Select(leaf => EvidenceManifest.HashLeafOrdered(CaseId, leaf.Position, leaf.Kind, leaf.Content))
            .ToList();
        var contents = leaves
            .Select(leaf => EvidenceManifest.HashContent(CaseId, leaf.Kind, leaf.Content))
            .ToList();
        var root = EvidenceManifest.BuildRootOrdered(hashes);
        var proof = EvidenceManifest.BuildProofOrdered(hashes, 0);

        Assert.True(EvidenceManifest.VerifyOrdered(hashes[0], 0, proof, 3, root));
        Assert.False(EvidenceManifest.VerifyOrdered(hashes[0], 1, proof, 3, root));
    }

    [Fact]
    public void A_leaf_from_another_case_does_not_verify_in_this_one()
    {
        var leaves = Leaves("{\"a\":1}", "{\"a\":2}");
        var hashes = leaves
            .Select(leaf => EvidenceManifest.HashLeafOrdered(CaseId, leaf.Position, leaf.Kind, leaf.Content))
            .ToList();
        var contents = leaves
            .Select(leaf => EvidenceManifest.HashContent(CaseId, leaf.Kind, leaf.Content))
            .ToList();
        var root = EvidenceManifest.BuildRootOrdered(hashes);
        var foreign = EvidenceManifest.HashLeafOrdered(Guid.NewGuid(), 0, "hit-payload", "{\"a\":1}");

        Assert.False(EvidenceManifest.VerifyOrdered(foreign, 0, EvidenceManifest.BuildProofOrdered(hashes, 0), 2, root));
    }

    [Fact]
    public void Every_leaf_proves_against_an_ordered_root_of_any_size()
    {
        for (var size = 1; size <= 9; size++)
        {
            var leaves = Enumerable.Range(0, size).Select(i => new EvidenceLeaf(i, "hit-payload", $"{{\"n\":{i}}}")).ToList();
            var hashes = leaves
                .Select(leaf => EvidenceManifest.HashLeafOrdered(CaseId, leaf.Position, leaf.Kind, leaf.Content))
                .ToList();
            var contents = leaves
            .Select(leaf => EvidenceManifest.HashContent(CaseId, leaf.Kind, leaf.Content))
            .ToList();
        var root = EvidenceManifest.BuildRootOrdered(hashes);

            for (var index = 0; index < size; index++)
            {
                var proof = EvidenceManifest.BuildProofOrdered(hashes, index);
                Assert.True(
                    EvidenceManifest.VerifyOrdered(hashes[index], index, proof, size, root),
                    $"leaf {index} of {size} did not verify");
            }
        }
    }

    [Fact]
    public void A_sealed_case_that_nobody_touched_verifies()
    {
        var (seal, metadata, leaves) = Sealed();

        var verification = EvidenceVerifier.Verify(CaseId, seal, leaves, metadata, Key);

        Assert.Equal(EvidenceVerdict.Verified, verification.Verdict);
        Assert.True(verification.CaseMetadataIntact);
        Assert.True(verification.Intact);
        Assert.Equal(3, verification.VerifiedPositions.Count);
        Assert.Empty(verification.DivergentPositions);
    }

    [Fact]
    public void A_case_that_was_never_sealed_says_so()
    {
        var verification = EvidenceVerifier.Verify(
            CaseId,
            null,
            Leaves("{\"a\":1}"),
            new CaseMetadata("INC-1", "t", "High", "Open", Now, null, 1, null),
            Key);

        Assert.Equal(EvidenceVerdict.NotSealed, verification.Verdict);
        Assert.False(verification.Intact);
    }

    [Fact]
    public void A_changed_record_is_reported_at_its_position()
    {
        var (seal, metadata, leaves) = Sealed();
        leaves[1] = leaves[1] with { Content = "{\"a\":\"rewritten\"}" };

        var verification = EvidenceVerifier.Verify(CaseId, seal, leaves, metadata, Key);

        Assert.Equal(EvidenceVerdict.Altered, verification.Verdict);
        Assert.Equal([1], verification.DivergentPositions);
        Assert.Equal([0, 2], verification.VerifiedPositions);
    }

    [Fact]
    public void A_deleted_record_is_reported_as_truncation()
    {
        var (seal, metadata, leaves) = Sealed();
        leaves.RemoveAt(2);

        var verification = EvidenceVerifier.Verify(CaseId, seal, leaves, metadata, Key);

        Assert.Equal(EvidenceVerdict.Truncated, verification.Verdict);
        Assert.Equal(3, verification.SealedLeafCount);
        Assert.Equal(2, verification.CurrentLeafCount);
        Assert.Contains(verification.Problems, problem => problem.Contains("missing"));
    }

    [Fact]
    public void A_record_added_after_sealing_is_reported_as_an_extension()
    {
        var (seal, metadata, leaves) = Sealed();
        leaves.Add(new EvidenceLeaf(3, "hit-payload", "{\"a\":4}"));

        var verification = EvidenceVerifier.Verify(CaseId, seal, leaves, metadata, Key);

        Assert.Equal(EvidenceVerdict.Extended, verification.Verdict);
        Assert.Contains(verification.Problems, problem => problem.Contains("added"));
    }

    [Fact]
    public void The_same_records_in_another_order_are_reported_as_moved_not_rewritten()
    {
        var (seal, metadata, leaves) = Sealed();
        leaves[0] = leaves[0] with { Position = 1 };
        leaves[1] = leaves[1] with { Position = 0 };

        var verification = EvidenceVerifier.Verify(CaseId, seal, leaves, metadata, Key);

        Assert.Equal(EvidenceVerdict.Reordered, verification.Verdict);
        Assert.Contains(verification.Problems, problem => problem.Contains("rearranged"));
    }

    [Fact]
    public void A_severity_edited_after_the_fact_is_reported_even_when_the_evidence_is_intact()
    {
        var (seal, metadata, leaves) = Sealed();
        var downgraded = metadata with { Severity = "Low" };

        var verification = EvidenceVerifier.Verify(CaseId, seal, leaves, downgraded, Key);

        Assert.Equal(EvidenceVerdict.Verified, verification.Verdict);
        Assert.False(verification.CaseMetadataIntact);
        Assert.False(verification.Intact);
        Assert.Contains(verification.Problems, problem => problem.Contains("metadata"));
    }

    [Fact]
    public void A_forged_seal_does_not_verify()
    {
        var (seal, metadata, leaves) = Sealed();
        var forged = new EvidenceSeal(CaseId, seal.ManifestRoot, seal.ManifestSignature, seal.CaseDigest, seal.LeafHashes, seal.ContentHashes, Now);

        var verification = EvidenceVerifier.Verify(CaseId, forged, leaves, metadata, "another-key");

        Assert.Equal(EvidenceVerdict.SignatureInvalid, verification.Verdict);
        Assert.False(verification.Intact);
    }

    [Fact]
    public async Task Sealing_a_case_writes_a_seal_row_that_verifies_against_the_database()
    {
        await using var connection = new SqliteConnection("DataSource=:memory:");
        await connection.OpenAsync();

        var options = new MirsaadOptions { CaseSigningKey = Key };
        var clock = new FixedClock(Now);
        var incident = new Incident("INC-2026-0001", "AWS access key detonated", IncidentSeverity.Critical, 88, Guid.NewGuid(), Now.AddHours(-3));

        await using (var db = Context(connection))
        {
            await db.Database.EnsureCreatedAsync();
            db.Incidents.Add(incident);
            db.EvidenceItems.Add(new EvidenceItem(incident.Id, "hit-payload", "first", "{\"a\":1}", 0, Now));
            db.EvidenceItems.Add(new EvidenceItem(incident.Id, "hit-payload", "second", "{\"a\":2}", 1, Now));
            db.EvidenceItems.Add(new EvidenceItem(incident.Id, "hit-payload", "third", "{\"a\":3}", 2, Now));
            await db.SaveChangesAsync();

            var root = await new CaseSealer(db, options, clock).SealAsync(incident);
            Assert.Equal(64, root.Length);
        }

        await using (var reader = Context(connection))
        {
            var stored = await reader.Incidents.FirstAsync(i => i.Id == incident.Id);
            var verification = await new CaseSealer(reader, options, clock).VerifyAsync(stored);

            Assert.Equal(EvidenceVerdict.Verified, verification.Verdict);
            Assert.True(verification.Intact);
        }
    }

    [Fact]
    public async Task A_record_edited_in_the_database_is_caught_by_verification()
    {
        await using var connection = new SqliteConnection("DataSource=:memory:");
        await connection.OpenAsync();

        var options = new MirsaadOptions { CaseSigningKey = Key };
        var clock = new FixedClock(Now);
        var incident = new Incident("INC-2026-0002", "Database credential detonated", IncidentSeverity.High, 70, Guid.NewGuid(), Now.AddHours(-3));

        await using (var db = Context(connection))
        {
            await db.Database.EnsureCreatedAsync();
            db.Incidents.Add(incident);
            db.EvidenceItems.Add(new EvidenceItem(incident.Id, "hit-payload", "first", "{\"a\":1}", 0, Now));
            db.EvidenceItems.Add(new EvidenceItem(incident.Id, "hit-payload", "second", "{\"a\":2}", 1, Now));
            await db.SaveChangesAsync();
            await new CaseSealer(db, options, clock).SealAsync(incident);

            await db.Database.ExecuteSqlRawAsync(
                "UPDATE evidence_items SET \"Content\" = 'rewritten-after-sealing' WHERE \"Position\" = 1");
        }

        await using (var reader = Context(connection))
        {
            var stored = await reader.Incidents.FirstAsync(i => i.Id == incident.Id);
            var verification = await new CaseSealer(reader, options, clock).VerifyAsync(stored);

            Assert.Equal(EvidenceVerdict.Altered, verification.Verdict);
            Assert.Equal([1], verification.DivergentPositions);
        }
    }

    [Fact]
    public async Task A_record_deleted_from_the_database_is_caught_by_verification()
    {
        await using var connection = new SqliteConnection("DataSource=:memory:");
        await connection.OpenAsync();

        var options = new MirsaadOptions { CaseSigningKey = Key };
        var clock = new FixedClock(Now);
        var incident = new Incident("INC-2026-0003", "API token detonated", IncidentSeverity.High, 70, Guid.NewGuid(), Now.AddHours(-3));

        await using (var db = Context(connection))
        {
            await db.Database.EnsureCreatedAsync();
            db.Incidents.Add(incident);
            db.EvidenceItems.Add(new EvidenceItem(incident.Id, "hit-payload", "first", "{\"a\":1}", 0, Now));
            db.EvidenceItems.Add(new EvidenceItem(incident.Id, "hit-payload", "second", "{\"a\":2}", 1, Now));
            await db.SaveChangesAsync();
            await new CaseSealer(db, options, clock).SealAsync(incident);

            await db.Database.ExecuteSqlRawAsync("DELETE FROM evidence_items WHERE \"Position\" = 1");
        }

        await using (var reader = Context(connection))
        {
            var stored = await reader.Incidents.FirstAsync(i => i.Id == incident.Id);
            var verification = await new CaseSealer(reader, options, clock).VerifyAsync(stored);

            Assert.Equal(EvidenceVerdict.Truncated, verification.Verdict);
        }
    }

    [Fact]
    public async Task A_case_that_was_never_sealed_exports_no_signature()
    {
        await using var connection = new SqliteConnection("DataSource=:memory:");
        await connection.OpenAsync();

        var options = new MirsaadOptions { CaseSigningKey = Key };
        var clock = new FixedClock(Now);
        var incident = new Incident("INC-2026-0004", "Unsealed case", IncidentSeverity.Low, 20, Guid.NewGuid(), Now);

        await using var db = Context(connection);
        await db.Database.EnsureCreatedAsync();
        db.Incidents.Add(incident);
        db.EvidenceItems.Add(new EvidenceItem(incident.Id, "hit-payload", "first", "{\"a\":1}", 0, Now));
        await db.SaveChangesAsync();

        var bundle = await new CaseSealer(db, options, clock).BuildBundleAsync(incident);

        Assert.False(bundle.Sealed);
        Assert.Equal(string.Empty, bundle.ManifestSignature);
        Assert.Equal("NotSealed", bundle.Verdict);
        Assert.Single(bundle.Evidence);
        Assert.True(bundle.Evidence[0].Verified is false);
    }

    [Fact]
    public async Task A_sealed_bundle_carries_a_proof_per_record_that_reaches_the_root()
    {
        await using var connection = new SqliteConnection("DataSource=:memory:");
        await connection.OpenAsync();

        var options = new MirsaadOptions { CaseSigningKey = Key };
        var clock = new FixedClock(Now);
        var incident = new Incident("INC-2026-0005", "SSH key detonated", IncidentSeverity.High, 70, Guid.NewGuid(), Now.AddHours(-3));

        await using var db = Context(connection);
        await db.Database.EnsureCreatedAsync();
        db.Incidents.Add(incident);
        for (var i = 0; i < 5; i++)
        {
            db.EvidenceItems.Add(new EvidenceItem(incident.Id, "hit-payload", $"record {i}", $"{{\"n\":{i}}}", i, Now));
        }

        await db.SaveChangesAsync();

        var sealer = new CaseSealer(db, options, clock);
        await sealer.SealAsync(incident);
        var bundle = await sealer.BuildBundleAsync(incident);

        Assert.True(bundle.Sealed);
        Assert.Equal(EvidenceManifest.OrderedFormat, bundle.EvidenceFormat);
        Assert.Equal(5, bundle.LeafCount);
        Assert.Equal("Verified", bundle.Verdict);
        Assert.All(bundle.Evidence, item => Assert.True(item.Verified));
        Assert.All(bundle.Evidence, item => Assert.True(EvidenceManifest.VerifyOrdered(
            item.LeafHash,
            item.Position,
            item.Proof,
            bundle.LeafCount,
            bundle.ManifestRoot)));
        Assert.False(string.IsNullOrWhiteSpace(bundle.ManifestSignature));
        Assert.False(string.IsNullOrWhiteSpace(bundle.CaseDigest));
    }

    private static MirsaadDbContext Context(SqliteConnection connection) =>
        new(new DbContextOptionsBuilder<MirsaadDbContext>().UseSqlite(connection).Options);
}
