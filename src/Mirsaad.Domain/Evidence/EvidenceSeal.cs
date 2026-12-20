using System.Security.Cryptography;
using System.Text;

namespace Mirsaad.Domain.Evidence;

/// <summary>
/// The record written when a case is sealed: the ordered leaf hashes the root was built from, the
/// digest of the case's own metadata, and the signature over both.
///
/// Keeping the leaf list is what lets a later verification say which record changed, which one is
/// missing, and whether the case file still describes the same case. A root on its own can only say
/// that something is wrong, and that is not an answer an incident review can use.
/// </summary>
public sealed class EvidenceSeal
{
    public const string SignatureAlgorithm = "HMAC-SHA256 over the manifest root and the case digest";

    private EvidenceSeal()
    {
    }

    public EvidenceSeal(
        Guid incidentId,
        string manifestRoot,
        string manifestSignature,
        string caseDigest,
        IReadOnlyList<string> leafHashes,
        IReadOnlyList<string> contentHashes,
        DateTime sealedAt)
    {
        Id = Guid.NewGuid();
        IncidentId = incidentId;
        ManifestRoot = manifestRoot;
        ManifestSignature = manifestSignature;
        CaseDigest = caseDigest;
        LeafHashes = leafHashes.ToList();
        ContentHashes = contentHashes.ToList();
        SealedAt = sealedAt;
        FormatVersion = EvidenceManifest.OrderedFormat;
    }

    public Guid Id { get; private set; }

    public Guid IncidentId { get; private set; }

    public string ManifestRoot { get; private set; } = string.Empty;

    public string ManifestSignature { get; private set; } = string.Empty;

    public string CaseDigest { get; private set; } = string.Empty;

    public List<string> LeafHashes { get; private set; } = [];

    /// <summary>The same records hashed without their position, used only to diagnose a failure.</summary>
    public List<string> ContentHashes { get; private set; } = [];

    public int FormatVersion { get; private set; }

    public DateTime SealedAt { get; private set; }

    public int LeafCount => LeafHashes.Count;
}

/// <summary>
/// The parts of a case that are not evidence items but are just as easy to change in a database: the
/// title, the severity, the status, the times. They are digested into the seal, so downgrading a
/// critical case after the fact is a verification failure rather than a quiet edit.
/// </summary>
public static class CaseDigest
{
    private const string Domain = "mirsaad-case-v1";

    public static string Compute(
        string reference,
        string title,
        string severity,
        string status,
        DateTime openedAt,
        DateTime? sealedAt,
        int detectionCount,
        string? summary)
    {
        var material = string.Join(
            '\n',
            Domain,
            $"reference={reference}",
            $"title={title}",
            $"severity={severity}",
            $"status={status}",
            $"openedAt={Mirsaad.Domain.Common.Utc.Normalise(openedAt):O}",
            $"sealedAt={(sealedAt is { } at ? Mirsaad.Domain.Common.Utc.Normalise(at).ToString("O") : "-")}",
            $"detections={detectionCount}",
            $"summary={summary ?? "-"}");

        return Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(material))).ToLowerInvariant();
    }
}
