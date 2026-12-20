namespace Mirsaad.Domain.Sources;

/// <summary>
/// The identity a case is opened against. For a dedicated address that is the address; for a shared
/// one it is the address plus the best available discriminator, so two subscribers behind one
/// carrier NAT do not become one case.
/// </summary>
public sealed record SourceAttribution(
    string CaseKey,
    string Address,
    bool Shared,
    string Discriminator,
    string Reason);

public static class SourceAttributionPolicy
{
    public const string ScannerFamily = "scanner";
    public const string UnknownFamily = "unknown";

    private static readonly (string Marker, string Family)[] Families =
    [
        ("masscan", ScannerFamily),
        ("zgrab", ScannerFamily),
        ("nmap", ScannerFamily),
        ("nikto", ScannerFamily),
        ("sqlmap", ScannerFamily),
        ("nuclei", ScannerFamily),
        ("shodan", ScannerFamily),
        ("censys", ScannerFamily),
        ("gobuster", ScannerFamily),
        ("dirbuster", ScannerFamily),
        ("curl", "curl"),
        ("wget", "wget"),
        ("aws-cli", "aws-cli"),
        ("boto", "aws-cli"),
        ("python", "python"),
        ("aiohttp", "python"),
        ("go-http-client", "go"),
        ("powershell", "powershell"),
        ("dotnet", "dotnet"),
        ("postmanruntime", "postman"),
        ("edg/", "browser-edge"),
        ("firefox/", "browser-firefox"),
        ("chrome/", "browser-chrome"),
        ("safari/", "browser-safari")
    ];

    /// <summary>
    /// The coarsest useful identity for a user agent: which tool or browser family sent the request.
    /// Coarse on purpose, because anything finer is trivially forged and anything finer is what the
    /// attacker controls.
    /// </summary>
    public static string AgentFamily(string? userAgent)
    {
        if (string.IsNullOrWhiteSpace(userAgent))
        {
            return UnknownFamily;
        }

        foreach (var (marker, family) in Families)
        {
            if (userAgent.Contains(marker, StringComparison.OrdinalIgnoreCase))
            {
                return family;
            }
        }

        var first = userAgent.Split(' ', 2, StringSplitOptions.RemoveEmptyEntries)[0].ToLowerInvariant();
        return first.Length switch
        {
            0 => UnknownFamily,
            > 24 => first[..24],
            _ => first
        };
    }

    public static bool IsBrowserFamily(string family) => family.StartsWith("browser-", StringComparison.Ordinal);

    public static SourceAttribution Derive(
        SourceAddress address,
        SharedSourceAssessment sharing,
        string? userAgent,
        bool interactive)
    {
        var family = AgentFamily(userAgent);
        if (!sharing.Shared)
        {
            return new SourceAttribution(
                $"src:{address.Address}",
                address.Address,
                false,
                family,
                "the address is treated as one actor");
        }

        var behaviour = interactive ? "interactive" : "automated";
        return new SourceAttribution(
            $"src:{address.Address}|{family}|{behaviour}",
            address.Address,
            true,
            $"{family}/{behaviour}",
            sharing.Reason);
    }
}
