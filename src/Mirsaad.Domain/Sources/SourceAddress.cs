using System.Net;

namespace Mirsaad.Domain.Sources;

public enum SourceFamily
{
    Unknown = 0,
    V4 = 1,
    V6 = 2
}

/// <summary>
/// An address as the platform reasons about it: normalised, placed inside the prefix an operator
/// would treat as one rented range, and marked when the address cannot belong to a single
/// subscriber by construction.
/// </summary>
public readonly record struct SourceAddress
{
    private SourceAddress(
        string address,
        SourceFamily family,
        string prefix,
        string? sharedReason,
        bool carrierGradeNat,
        bool privateSpace)
    {
        Address = address;
        Family = family;
        Prefix = prefix;
        SharedReason = sharedReason;
        CarrierGradeNat = carrierGradeNat;
        PrivateSpace = privateSpace;
    }

    public string Address { get; }

    public SourceFamily Family { get; }

    /// <summary>A /24 for IPv4 and a /64 for IPv6: one rented range, not one host.</summary>
    public string Prefix { get; }

    /// <summary>Set when the address is shared before any behaviour is observed.</summary>
    public string? SharedReason { get; }

    /// <summary>Inside 100.64.0.0/10, which exists precisely to share one address between subscribers.</summary>
    public bool CarrierGradeNat { get; }

    /// <summary>RFC 1918 or IPv6 unique-local: usually a gateway or a VPN concentrator.</summary>
    public bool PrivateSpace { get; }

    public bool Parsed => Family != SourceFamily.Unknown;

    public bool SharedByDesign => SharedReason is not null;

    public static SourceAddress Parse(string? raw)
    {
        var text = (raw ?? string.Empty).Trim();
        if (text.Length == 0 || !IPAddress.TryParse(text, out var ip))
        {
            return new SourceAddress(text.Length == 0 ? "unknown" : text, SourceFamily.Unknown, "unknown", null, false, false);
        }

        var octets = ip.GetAddressBytes();
        return octets.Length switch
        {
            4 => ParseV4(ip, octets),
            16 => ParseV6(ip, octets),
            _ => new SourceAddress(ip.ToString(), SourceFamily.Unknown, "unknown", null, false, false)
        };
    }

    public bool SharesPrefixWith(SourceAddress other) => Parsed && other.Parsed && Prefix == other.Prefix;

    private static SourceAddress ParseV4(IPAddress ip, byte[] octets)
    {
        var prefix = $"{octets[0]}.{octets[1]}.{octets[2]}.0/24";
        var carrierGradeNat = octets[0] == 100 && octets[1] is >= 64 and <= 127;
        var privateSpace = octets[0] == 10 ||
                           (octets[0] == 172 && octets[1] is >= 16 and <= 31) ||
                           (octets[0] == 192 && octets[1] == 168);

        var reason = carrierGradeNat
            ? "carrier-grade NAT (100.64.0.0/10), where one address fronts many subscribers"
            : privateSpace
                ? "private space, where the address identifies a gateway or a VPN concentrator rather than a host"
                : null;

        return new SourceAddress(ip.ToString(), SourceFamily.V4, prefix, reason, carrierGradeNat, privateSpace);
    }

    private static SourceAddress ParseV6(IPAddress ip, byte[] octets)
    {
        var prefix =
            $"{octets[0]:x2}{octets[1]:x2}:{octets[2]:x2}{octets[3]:x2}:{octets[4]:x2}{octets[5]:x2}:{octets[6]:x2}{octets[7]:x2}::/64";
        var uniqueLocal = (octets[0] & 0xFE) == 0xFC;
        var linkLocal = octets[0] == 0xFE && (octets[1] & 0xC0) == 0x80;
        var privateSpace = uniqueLocal || linkLocal;

        var reason = privateSpace
            ? "unique-local or link-local space, where the address identifies a gateway rather than a host"
            : null;

        return new SourceAddress(ip.ToString(), SourceFamily.V6, prefix, reason, false, privateSpace);
    }
}
