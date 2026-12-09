using Mirsaad.Infrastructure.Data;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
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
    IReadOnlyList<string> Proof);

/// <summary>
/// The exported case file. It carries the evidence, the leaf hash of each item, the proof path from
/// that leaf to the root, and the signature over the root, so a reader can verify one item without
/// trusting the export as a whole.
/// </summary>
public sealed record CaseBundle(
    string Reference,
    string Title,
    string Severity,
    string Status,
    DateTime OpenedAt,
    DateTime? SealedAt,
    string ManifestRoot,
    string ManifestSignature,
    string SignatureAlgorithm,
    IReadOnlyList<CaseBundleEvidence> Evidence,
    IReadOnlyList<string> Verification)
{
    public string ToJson() => JsonSerializer.Serialize(this, new JsonSerializerOptions { WriteIndented = true });
}

/// <summary>
/// Seals an incident's evidence into a Merkle manifest and signs the root. Sealing happens once: a
/// case that could be re-sealed would prove nothing.
/// </summary>
public sealed class CaseSealer(MirsaadDbContext db, MirsaadOptions options, IClock clock)
{
    public const string SignatureAlgorithm = "HMAC-SHA256 over the manifest root";

    public async Task<string> SealAsync(Incident incident, CancellationToken cancellationToken = default)
    {
        var leaves = await LoadLeafHashesAsync(incident.Id, cancellationToken);
        if (leaves.Count == 0)
        {
            throw new DomainException("There is no evidence to seal on this incident.");
        }

        var root = EvidenceManifest.BuildRoot(leaves);
        incident.Seal(root, Sign(root), clock.UtcNow);
        await db.SaveChangesAsync(cancellationToken);
        return root;
    }

    public async Task<CaseBundle> BuildBundleAsync(Incident incident, CancellationToken cancellationToken = default)
    {
        var items = await db.EvidenceItems
            .Where(e => e.IncidentId == incident.Id)
            .OrderBy(e => e.Position)
            .ToListAsync(cancellationToken);

        var leaves = items.Select(i => i.ContentHash).ToList();
        var root = incident.ManifestRoot ?? EvidenceManifest.BuildRoot(leaves);

        var evidence = items
            .Select((item, index) => new CaseBundleEvidence(
                item.Position,
                item.Kind,
                item.Description,
                item.Content,
                item.ContentHash,
                EvidenceManifest.BuildProof(leaves, index)))
            .ToList();

        return new CaseBundle(
            incident.Reference,
            incident.Title,
            incident.Severity.Label(),
            incident.Status.Label(),
            incident.OpenedAt,
            incident.SealedAt,
            root,
            incident.ManifestSignature ?? Sign(root),
            SignatureAlgorithm,
            evidence,
            [
                "Recompute each leaf as sha256(kind + \"\\n\" + content) and compare it with leafHash.",
                "Walk the leaf up through proof, hashing the concatenation of each ordered pair, to reach manifestRoot.",
                "Verify the HMAC-SHA256 signature over manifestRoot with the case key held by the platform.",
                "A single changed byte in any item changes its leaf hash and the root, so the bundle fails to verify."
            ]);
    }

    private async Task<List<string>> LoadLeafHashesAsync(Guid incidentId, CancellationToken cancellationToken) =>
        await db.EvidenceItems
            .Where(e => e.IncidentId == incidentId)
            .OrderBy(e => e.Position)
            .Select(e => e.ContentHash)
            .ToListAsync(cancellationToken);

    private string Sign(string root)
    {
        var mac = HMACSHA256.HashData(
            Encoding.UTF8.GetBytes(options.CaseSigningKey),
            Encoding.UTF8.GetBytes(root));
        return Convert.ToHexString(mac).ToLowerInvariant();
    }
}
