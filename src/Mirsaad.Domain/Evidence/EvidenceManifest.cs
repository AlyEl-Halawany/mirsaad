using System.Security.Cryptography;
using System.Text;

namespace Mirsaad.Domain.Evidence;

/// <summary>
/// A single piece of case evidence: the hit payload, the correlation finding, the playbook step
/// output. The content is stored next to its hash so the hash can be recomputed on export and a
/// changed byte is visible.
/// </summary>
public sealed class EvidenceItem
{
    private EvidenceItem()
    {
    }

    public EvidenceItem(Guid incidentId, string kind, string description, string content, int position, DateTime createdAt)
    {
        Id = Guid.NewGuid();
        IncidentId = incidentId;
        Kind = kind;
        Description = description;
        Content = content;
        ContentHash = EvidenceManifest.HashLeaf(kind, content);
        Position = position;
        CreatedAt = createdAt;
    }

    public Guid Id { get; private set; }

    public Guid IncidentId { get; private set; }

    public string Kind { get; private set; } = "payload";

    public string Description { get; private set; } = string.Empty;

    public string Content { get; private set; } = string.Empty;

    public string ContentHash { get; private set; } = string.Empty;

    public int Position { get; private set; }

    public DateTime CreatedAt { get; private set; }
}

/// <summary>
/// A Merkle tree over the evidence leaves. Sealing an incident records the root; a single leaf can
/// then be proven against the root without re-reading the whole case, which is the point of the
/// structure and the reason it is not just a hash of every file glued together.
/// </summary>
public static class EvidenceManifest
{
    public static string HashLeaf(string kind, string content)
    {
        var bytes = SHA256.HashData(Encoding.UTF8.GetBytes(kind + "\n" + content));
        return Convert.ToHexString(bytes).ToLowerInvariant();
    }

    public static string BuildRoot(IReadOnlyList<string> leafHashes)
    {
        if (leafHashes.Count == 0)
        {
            return HashLeaf("empty", string.Empty);
        }

        var level = leafHashes.ToList();
        while (level.Count > 1)
        {
            var next = new List<string>((level.Count + 1) / 2);
            for (var i = 0; i < level.Count; i += 2)
            {
                var left = level[i];
                var right = i + 1 < level.Count ? level[i + 1] : left;
                next.Add(HashPair(left, right));
            }

            level = next;
        }

        return level[0];
    }

    /// <summary>The sibling hashes needed to walk one leaf up to the root.</summary>
    public static IReadOnlyList<string> BuildProof(IReadOnlyList<string> leafHashes, int index)
    {
        if (leafHashes.Count == 0)
        {
            throw new ArgumentOutOfRangeException(nameof(leafHashes), "A proof needs at least one leaf.");
        }

        if (index < 0 || index >= leafHashes.Count)
        {
            throw new ArgumentOutOfRangeException(nameof(index));
        }

        var proof = new List<string>();
        var level = leafHashes.ToList();
        var position = index;

        while (level.Count > 1)
        {
            var sibling = position % 2 == 0 ? position + 1 : position - 1;
            proof.Add(sibling < level.Count ? level[sibling] : level[position]);

            var next = new List<string>((level.Count + 1) / 2);
            for (var i = 0; i < level.Count; i += 2)
            {
                var left = level[i];
                var right = i + 1 < level.Count ? level[i + 1] : left;
                next.Add(HashPair(left, right));
            }

            position /= 2;
            level = next;
        }

        return proof;
    }

    public static bool Verify(string leafHash, IReadOnlyList<string> proof, string root)
    {
        var current = leafHash;
        foreach (var sibling in proof)
        {
            current = string.CompareOrdinal(current, sibling) <= 0
                ? HashPair(current, sibling)
                : HashPair(sibling, current);
        }

        return string.Equals(current, root, StringComparison.Ordinal);
    }

    private static string HashPair(string left, string right)
    {
        var ordered = string.CompareOrdinal(left, right) <= 0 ? left + right : right + left;
        var bytes = SHA256.HashData(Encoding.UTF8.GetBytes(ordered));
        return Convert.ToHexString(bytes).ToLowerInvariant();
    }
}
