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
        ContentHash = EvidenceManifest.HashLeafOrdered(incidentId, position, kind, content);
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
    /// <summary>The format the sealer writes. Version 1 stays readable so a bundle exported before it still verifies.</summary>
    public const int OrderedFormat = 2;

    private const string LeafDomain = "mirsaad-leaf-v2";
    private const string NodeDomain = "mirsaad-node-v2";
    private const string ContentDomain = "mirsaad-content-v2";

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

    /// <summary>
    /// A leaf that binds the case, the position in the case and the content together. Binding the
    /// position is what makes a reordering visible; binding the case is what stops a leaf being lifted
    /// out of one case and into another.
    /// </summary>
    public static string HashLeafOrdered(Guid incidentId, int position, string kind, string content)
    {
        var material = string.Join('\n', LeafDomain, incidentId.ToString("N"), position.ToString(), kind, content);
        return Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(material))).ToLowerInvariant();
    }

    /// <summary>
    /// A hash of what a record says, without where it sits. It is never used for integrity, only to
    /// tell a rearranged case apart from a rewritten one when a verification fails.
    /// </summary>
    public static string HashContent(Guid incidentId, string kind, string content)
    {
        var material = string.Join('\n', ContentDomain, incidentId.ToString("N"), kind, content);
        return Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(material))).ToLowerInvariant();
    }

    /// <summary>
    /// Ordered, domain-separated pair hashing. Two properties matter that version 1 does not have:
    /// the two inputs are not interchangeable, so the tree encodes order; and a leaf hash can never
    /// equal a node hash, so a two-leaf case cannot collide with a three-leaf one. An odd node is
    /// carried up unchanged rather than duplicated.
    /// </summary>
    public static string HashNode(string left, string right)
    {
        var material = string.Join('\n', NodeDomain, left, right);
        return Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(material))).ToLowerInvariant();
    }

    public static string BuildRootOrdered(IReadOnlyList<string> leafHashes)
    {
        if (leafHashes.Count == 0)
        {
            return HashLeafOrdered(Guid.Empty, 0, "empty", string.Empty);
        }

        var level = leafHashes.ToList();
        while (level.Count > 1)
        {
            var next = new List<string>((level.Count + 1) / 2);
            for (var i = 0; i < level.Count; i += 2)
            {
                next.Add(i + 1 < level.Count ? HashNode(level[i], level[i + 1]) : level[i]);
            }

            level = next;
        }

        return level[0];
    }

    public static IReadOnlyList<string> BuildProofOrdered(IReadOnlyList<string> leafHashes, int index)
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
            var rightChild = position % 2 == 1;
            if (rightChild || position + 1 < level.Count)
            {
                proof.Add(rightChild ? level[position - 1] : level[position + 1]);
            }

            var next = new List<string>((level.Count + 1) / 2);
            for (var i = 0; i < level.Count; i += 2)
            {
                next.Add(i + 1 < level.Count ? HashNode(level[i], level[i + 1]) : level[i]);
            }

            position /= 2;
            level = next;
        }

        return proof;
    }

    /// <summary>
    /// Walks one leaf to the root using the position it was sealed at, so a proof only verifies in the
    /// place it came from.
    /// </summary>
    public static bool VerifyOrdered(string leafHash, int position, IReadOnlyList<string> proof, int leafCount, string root)
    {
        if (leafCount <= 0 || position < 0 || position >= leafCount)
        {
            return false;
        }

        var current = leafHash;
        var index = position;
        var count = leafCount;
        var consumed = 0;

        while (count > 1)
        {
            var rightChild = index % 2 == 1;
            if (rightChild || index + 1 < count)
            {
                if (consumed >= proof.Count)
                {
                    return false;
                }

                var sibling = proof[consumed++];
                current = rightChild ? HashNode(sibling, current) : HashNode(current, sibling);
            }

            index /= 2;
            count = (count + 1) / 2;
        }

        return consumed == proof.Count && string.Equals(current, root, StringComparison.Ordinal);
    }

    private static string HashPair(string left, string right)
    {
        var ordered = string.CompareOrdinal(left, right) <= 0 ? left + right : right + left;
        var bytes = SHA256.HashData(Encoding.UTF8.GetBytes(ordered));
        return Convert.ToHexString(bytes).ToLowerInvariant();
    }
}
