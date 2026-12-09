using System.Security.Cryptography;
using System.Text;
using Mirsaad.Domain.Common;

namespace Mirsaad.Domain.Tokens;

/// <summary>
/// Every credential the platform plants carries a tag derived from the token id and a
/// server-side pepper. Recognition is a lookup on that tag, so the platform can name the token
/// behind a leaked secret without ever storing the secret itself.
/// </summary>
public static class TokenTags
{
    public const int TagLength = 10;

    // Crockford-style alphabet: no I, O, 0 or 1, so a tag read off a screenshot or a
    // terminal is not ambiguous.
    private const string Alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";

    public static string Create(string pepper, Guid tokenId)
    {
        if (string.IsNullOrWhiteSpace(pepper))
        {
            throw new DomainException("A token pepper is required to derive a tag.");
        }

        var mac = HMACSHA256.HashData(Encoding.UTF8.GetBytes(pepper), tokenId.ToByteArray());
        var builder = new StringBuilder(TagLength);
        for (var i = 0; i < TagLength; i++)
        {
            builder.Append(Alphabet[mac[i] % Alphabet.Length]);
        }

        return builder.ToString();
    }

    public static string Normalise(string tag) => tag.Trim().ToUpperInvariant();

    public static bool IsWellFormed(string? tag) =>
        tag is { Length: TagLength } && tag.All(c => Alphabet.Contains(c));
}
