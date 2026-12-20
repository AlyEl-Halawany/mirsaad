using System.Security.Cryptography;
using System.Text;

namespace Mirsaad.Domain.Evidence;

public enum EvidenceVerdict
{
    /// <summary>The case has never been sealed, so there is nothing to verify against.</summary>
    NotSealed = 0,

    /// <summary>Every leaf matches the sealed manifest and the signature holds.</summary>
    Verified = 1,

    /// <summary>At least one record's content or kind changed after sealing.</summary>
    Altered = 2,

    /// <summary>Records are missing from the case.</summary>
    Truncated = 3,

    /// <summary>Records were added to the case after sealing.</summary>
    Extended = 4,

    /// <summary>The same records are present in a different order.</summary>
    Reordered = 5,

    /// <summary>The seal does not verify, so the root, the digest or the key is not the one used.</summary>
    SignatureInvalid = 6
}

/// <summary>The facts about a case that the seal covers, taken from the incident as it stands now.</summary>
public sealed record CaseMetadata(
    string Reference,
    string Title,
    string Severity,
    string Status,
    DateTime OpenedAt,
    DateTime? SealedAt,
    int DetectionCount,
    string? Summary);

/// <summary>One evidence record as it stands in the database now.</summary>
public sealed record EvidenceLeaf(int Position, string Kind, string Content);

public sealed record EvidenceVerification(
    EvidenceVerdict Verdict,
    string Summary,
    IReadOnlyList<string> Problems,
    IReadOnlyList<int> VerifiedPositions,
    IReadOnlyList<int> DivergentPositions,
    int SealedLeafCount,
    int CurrentLeafCount,
    bool CaseMetadataIntact)
{
    public bool Intact => Verdict == EvidenceVerdict.Verified && CaseMetadataIntact;
}

/// <summary>
/// Re-derives the seal from what the database currently holds and reports what changed. The signing
/// key is assumed uncompromised: the attacker this defends against can write rows, not read the key.
/// </summary>
public static class EvidenceVerifier
{
    public static EvidenceVerification Verify(
        Guid incidentId,
        EvidenceSeal? seal,
        IReadOnlyList<EvidenceLeaf> current,
        CaseMetadata metadata,
        string signingKey)
    {
        if (seal is null)
        {
            return new EvidenceVerification(
                EvidenceVerdict.NotSealed,
                "this case has no seal, so there is nothing to verify it against",
                ["no seal record exists for this case"],
                [],
                [],
                0,
                current.Count,
                true);
        }

        var problems = new List<string>();

        if (!SignatureHolds(seal, signingKey))
        {
            problems.Add("the seal signature does not verify against the case key, so the root or the digest was replaced after sealing");
            return new EvidenceVerification(
                EvidenceVerdict.SignatureInvalid,
                "the seal itself does not verify",
                problems,
                [],
                [],
                seal.LeafCount,
                current.Count,
                true);
        }

        var ordered = current.OrderBy(leaf => leaf.Position).ToList();
        var recomputed = ordered
            .Select(leaf => EvidenceManifest.HashLeafOrdered(incidentId, leaf.Position, leaf.Kind, leaf.Content))
            .ToList();

        var metadataIntact = string.Equals(SealedMetadataDigest(metadata), seal.CaseDigest, StringComparison.Ordinal);
        if (!metadataIntact)
        {
            problems.Add("the case metadata (reference, title, severity, status, times or detection count) changed after sealing");
        }

        var contents = ordered
            .Select(leaf => EvidenceManifest.HashContent(incidentId, leaf.Kind, leaf.Content))
            .ToList();

        var verdict = Compare(seal, recomputed, contents, ordered, problems);

        var root = EvidenceManifest.BuildRootOrdered(recomputed);
        if (verdict == EvidenceVerdict.Verified && !string.Equals(root, seal.ManifestRoot, StringComparison.Ordinal))
        {
            problems.Add("the recomputed root does not match the sealed root even though every leaf does, which means the tree, not the evidence, was rewritten");
            verdict = EvidenceVerdict.Altered;
        }

        var verified = verdict == EvidenceVerdict.Verified
            ? ordered.Select(leaf => leaf.Position).ToList()
            : ordered
                .Where((leaf, index) => index < seal.LeafHashes.Count && recomputed[index] == seal.LeafHashes[index])
                .Select(leaf => leaf.Position)
                .ToList();

        var divergent = ordered
            .Where((leaf, index) => index >= seal.LeafHashes.Count || recomputed[index] != seal.LeafHashes[index])
            .Select(leaf => leaf.Position)
            .ToList();

        return new EvidenceVerification(
            verdict,
            Describe(verdict, ordered.Count, seal.LeafCount, metadataIntact),
            problems,
            verified,
            divergent,
            seal.LeafCount,
            ordered.Count,
            metadataIntact);
    }

    public static string SealedMetadataDigest(CaseMetadata metadata) => CaseDigest.Compute(
        metadata.Reference,
        metadata.Title,
        metadata.Severity,
        metadata.Status,
        metadata.OpenedAt,
        metadata.SealedAt,
        metadata.DetectionCount,
        metadata.Summary);

    public static string Sign(string manifestRoot, string caseDigest, string signingKey) =>
        Convert.ToHexString(
                HMACSHA256.HashData(
                    Encoding.UTF8.GetBytes(signingKey),
                    Encoding.UTF8.GetBytes(manifestRoot + "\n" + caseDigest)))
            .ToLowerInvariant();

    private static EvidenceVerdict Compare(
        EvidenceSeal seal,
        IReadOnlyList<string> recomputed,
        IReadOnlyList<string> contents,
        IReadOnlyList<EvidenceLeaf> ordered,
        List<string> problems)
    {
        var sealedLeaves = seal.LeafHashes;
        var sealedContents = seal.ContentHashes;

        var positionBoundMismatch = sealedLeaves.Count != recomputed.Count ||
                                    Enumerable.Range(0, Math.Min(sealedLeaves.Count, recomputed.Count))
                                        .Any(index => sealedLeaves[index] != recomputed[index]);

        if (!positionBoundMismatch)
        {
            return EvidenceVerdict.Verified;
        }

        // Count alone is not the answer: a record can be removed and another added in the same edit,
        // and reporting that as truncation would be wrong. The content hashes say what is actually
        // present, which is how a missing record is told from a rewritten one and from a moved one.
        var sealedSet = sealedContents.OrderBy(hash => hash, StringComparer.Ordinal).ToList();
        var currentSet = contents.OrderBy(hash => hash, StringComparer.Ordinal).ToList();

        if (sealedSet.SequenceEqual(currentSet, StringComparer.Ordinal))
        {
            var moved = Enumerable.Range(0, Math.Min(sealedLeaves.Count, recomputed.Count))
                .Where(index => sealedLeaves[index] != recomputed[index])
                .ToList();
            problems.Add($"the sealed records are all present but {moved.Count} of them are not where they were sealed: the case was rearranged, not rewritten");
            return EvidenceVerdict.Reordered;
        }

        var missing = sealedSet.Except(currentSet, StringComparer.Ordinal).Count();
        var added = currentSet.Except(sealedSet, StringComparer.Ordinal).Count();

        if (added == 0 && currentSet.Count < sealedSet.Count)
        {
            problems.Add($"{missing} of {sealedLeaves.Count} sealed records are missing from the case");
            return EvidenceVerdict.Truncated;
        }

        if (missing == 0 && currentSet.Count > sealedSet.Count)
        {
            problems.Add($"{added} records were added to the case after it was sealed");
            return EvidenceVerdict.Extended;
        }

        var changedPositions = ordered
            .Where((leaf, index) => index >= sealedLeaves.Count || recomputed[index] != sealedLeaves[index])
            .Select(leaf => leaf.Position)
            .ToList();
        problems.Add($"records at positions {string.Join(", ", changedPositions)} no longer match what was sealed ({missing} missing, {added} added)");
        return EvidenceVerdict.Altered;
    }

    private static string Describe(EvidenceVerdict verdict, int current, int sealedCount, bool metadataIntact) => verdict switch
    {
        EvidenceVerdict.Verified when metadataIntact => $"all {sealedCount} sealed records verify against the sealed root and the case metadata is unchanged",
        EvidenceVerdict.Verified => $"all {sealedCount} sealed records verify against the sealed root, but the case metadata changed",
        EvidenceVerdict.Altered => "the evidence does not match what was sealed",
        EvidenceVerdict.Truncated => $"the case holds {current} of {sealedCount} sealed records",
        EvidenceVerdict.Extended => $"the case holds {current} records against {sealedCount} sealed",
        EvidenceVerdict.Reordered => "the sealed records are present but not in the order they were sealed in",
        EvidenceVerdict.SignatureInvalid => "the seal does not verify",
        _ => "the case is not sealed"
    };

    private static bool SignatureHolds(EvidenceSeal seal, string signingKey)
    {
        var expected = Encoding.UTF8.GetBytes(Sign(seal.ManifestRoot, seal.CaseDigest, signingKey));
        var actual = Encoding.UTF8.GetBytes(seal.ManifestSignature);
        return expected.Length == actual.Length && CryptographicOperations.FixedTimeEquals(expected, actual);
    }
}
