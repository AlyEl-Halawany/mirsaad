using Mirsaad.Infrastructure.Data;
using Microsoft.EntityFrameworkCore;
using Mirsaad.Domain.Common;
using Mirsaad.Domain.Evidence;
using Mirsaad.Domain.Incidents;
using Mirsaad.Infrastructure.Configuration;

namespace Mirsaad.Infrastructure.Evidence;

public sealed record CaseBundleEvidence(
    int Position,
    string Kind,
    string Description,
    string Content,
    string LeafHash,
    IReadOnlyList<string> Proof,
    bool Verified);

/// <summary>
/// The exported case file. It carries the evidence, the leaf hash of each item, the proof path from
/// that leaf to the root, the case digest and the signature over both, so a reader can verify one
/// item without trusting the export as a whole, and can tell a rearranged case from a rewritten one.
/// </summary>
public sealed record CaseBundle(
    string Reference,
    string Title,
    string Severity,
    string Status,
    DateTime OpenedAt,
    DateTime? SealedAt,
    int EvidenceFormat,
    bool Sealed,
    string ManifestRoot,
    string ManifestSignature,
    string CaseDigest,
    string SignatureAlgorithm,
    int LeafCount,
    string Verdict,
    IReadOnlyList<string> Problems,
    IReadOnlyList<CaseBundleEvidence> Evidence,
    IReadOnlyList<string> Verification)
{
    public string ToJson() => System.Text.Json.JsonSerializer.Serialize(
        this,
        new System.Text.Json.JsonSerializerOptions { WriteIndented = true });
}

/// <summary>
/// Seals an incident's evidence into an ordered Merkle manifest, digests the case's own metadata,
/// and signs both. Sealing happens once: a case that could be re-sealed would prove nothing.
/// </summary>
public sealed class CaseSealer(MirsaadDbContext db, MirsaadOptions options, IClock clock)
{
    public const string SignatureAlgorithm = EvidenceSeal.SignatureAlgorithm;

    public async Task<string> SealAsync(Incident incident, CancellationToken cancellationToken = default)
    {
        var items = await LoadItemsAsync(incident.Id, cancellationToken);
        if (items.Count == 0)
        {
            throw new DomainException("There is no evidence to seal on this incident.");
        }

        var leaves = items
            .Select(item => EvidenceManifest.HashLeafOrdered(incident.Id, item.Position, item.Kind, item.Content))
            .ToList();
        var contents = items
            .Select(item => EvidenceManifest.HashContent(incident.Id, item.Kind, item.Content))
            .ToList();
        var root = EvidenceManifest.BuildRootOrdered(leaves);
        var sealedAt = clock.UtcNow;
        var digest = CaseDigest.Compute(
            incident.Reference,
            incident.Title,
            incident.Severity.Label(),
            incident.Status.Label(),
            incident.OpenedAt,
            sealedAt,
            incident.DetectionCount,
            incident.Summary);
        var signature = EvidenceVerifier.Sign(root, digest, options.CaseSigningKey);

        incident.Seal(root, signature, sealedAt);
        db.EvidenceSeals.Add(new EvidenceSeal(incident.Id, root, signature, digest, leaves, contents, sealedAt));
        await db.SaveChangesAsync(cancellationToken);
        return root;
    }

    /// <summary>
    /// Re-derives the seal from the rows that exist now. This is the call an analyst makes when a case
    /// is questioned, and the one the console's verify action runs.
    /// </summary>
    public async Task<EvidenceVerification> VerifyAsync(Incident incident, CancellationToken cancellationToken = default)
    {
        var seal = await db.EvidenceSeals
            .AsNoTracking()
            .FirstOrDefaultAsync(s => s.IncidentId == incident.Id, cancellationToken);
        var items = await LoadItemsAsync(incident.Id, cancellationToken);

        var leaves = items
            .Select(item => new EvidenceLeaf(item.Position, item.Kind, item.Content))
            .ToList();

        return EvidenceVerifier.Verify(incident.Id, seal, leaves, Metadata(incident), options.CaseSigningKey);
    }

    public async Task<CaseBundle> BuildBundleAsync(Incident incident, CancellationToken cancellationToken = default)
    {
        var items = await LoadItemsAsync(incident.Id, cancellationToken);
        var seal = await db.EvidenceSeals
            .AsNoTracking()
            .FirstOrDefaultAsync(s => s.IncidentId == incident.Id, cancellationToken);

        var leaves = items
            .Select(item => EvidenceManifest.HashLeafOrdered(incident.Id, item.Position, item.Kind, item.Content))
            .ToList();
        var root = seal?.ManifestRoot ?? EvidenceManifest.BuildRootOrdered(leaves);
        var verification = EvidenceVerifier.Verify(
            incident.Id,
            seal,
            items.Select(item => new EvidenceLeaf(item.Position, item.Kind, item.Content)).ToList(),
            Metadata(incident),
            options.CaseSigningKey);

        var evidence = items
            .Select((item, index) => new CaseBundleEvidence(
                item.Position,
                item.Kind,
                item.Description,
                item.Content,
                leaves[index],
                EvidenceManifest.BuildProofOrdered(leaves, index),
                verification.VerifiedPositions.Contains(item.Position)))
            .ToList();

        return new CaseBundle(
            incident.Reference,
            incident.Title,
            incident.Severity.Label(),
            incident.Status.Label(),
            incident.OpenedAt,
            incident.SealedAt,
            EvidenceManifest.OrderedFormat,
            seal is not null,
            root,
            seal?.ManifestSignature ?? string.Empty,
            seal?.CaseDigest ?? string.Empty,
            SignatureAlgorithm,
            leaves.Count,
            verification.Verdict.ToString(),
            verification.Problems,
            evidence,
            [
                "Recompute each leaf as sha256(\"mirsaad-leaf-v2\" + incidentId + position + kind + content) and compare it with leafHash.",
                "Walk the leaf up through proof, hashing each ordered pair with sha256(\"mirsaad-node-v2\" + left + right), to reach manifestRoot.",
                "Recompute the case digest from reference, title, severity, status, openedAt, sealedAt, detection count and summary, and compare it with caseDigest.",
                "Verify the HMAC-SHA256 signature over manifestRoot and caseDigest with the case key held by the platform.",
                "A single changed byte, a moved record, a deleted record or an edited severity changes one of those values and the bundle fails to verify.",
                "An unsealed case carries no signature: sealed is false and the evidence is only as good as the database it came from."
            ]);
    }

    private static CaseMetadata Metadata(Incident incident) => new(
        incident.Reference,
        incident.Title,
        incident.Severity.Label(),
        incident.Status.Label(),
        incident.OpenedAt,
        incident.SealedAt,
        incident.DetectionCount,
        incident.Summary);

    private async Task<List<EvidenceItem>> LoadItemsAsync(Guid incidentId, CancellationToken cancellationToken) =>
        await db.EvidenceItems
            .AsNoTracking()
            .Where(e => e.IncidentId == incidentId)
            .OrderBy(e => e.Position)
            .ToListAsync(cancellationToken);
}
