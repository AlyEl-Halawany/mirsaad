using System.Net;
using Microsoft.Extensions.Configuration;

namespace Mirsaad.Infrastructure.Configuration;

/// <summary>
/// The values that must be the same on every instance for the platform to behave consistently: the
/// pepper that derives token tags, the key that signs a sealed case, and the address ranges that
/// count as inside the estate.
/// </summary>
public sealed class MirsaadOptions
{
    public const string SectionName = "Mirsaad";

    public string TokenPepper { get; set; } = "dev-token-pepper-change-me";

    public string CaseSigningKey { get; set; } = "dev-case-signing-key-change-me";

    public string[] InternalCidrs { get; set; } = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"];

    public int WebhookToleranceMinutes { get; set; } = 5;

    public int DetonationCooldownSeconds { get; set; } = 15;

    public string? SeedDemoData { get; set; }

    public static MirsaadOptions FromConfiguration(IConfiguration configuration)
    {
        var section = configuration.GetSection(SectionName);
        var options = new MirsaadOptions();

        if (section[nameof(TokenPepper)] is { Length: > 0 } pepper)
        {
            options.TokenPepper = pepper;
        }

        if (section[nameof(CaseSigningKey)] is { Length: > 0 } key)
        {
            options.CaseSigningKey = key;
        }

        var cidrs = section.GetSection(nameof(InternalCidrs)).GetChildren()
            .Select(child => child.Value)
            .OfType<string>()
            .ToArray();
        if (cidrs.Length > 0)
        {
            options.InternalCidrs = cidrs;
        }

        if (int.TryParse(section[nameof(WebhookToleranceMinutes)], out var tolerance))
        {
            options.WebhookToleranceMinutes = tolerance;
        }

        if (int.TryParse(section[nameof(DetonationCooldownSeconds)], out var cooldown))
        {
            options.DetonationCooldownSeconds = cooldown;
        }

        options.SeedDemoData = section[nameof(SeedDemoData)];
        return options;
    }
}

/// <summary>
/// Decides whether an address is inside the estate. Insider classification depends on this, so it is
/// a service with a test rather than a string comparison in the middle of a rule.
/// </summary>
public sealed class NetworkClassifier(IEnumerable<string> cidrs)
{
    private readonly IReadOnlyList<IPNetwork> _networks = cidrs
        .Select(value => IPNetwork.TryParse(value, out var network) ? network : (IPNetwork?)null)
        .OfType<IPNetwork>()
        .ToList();

    public bool IsInternal(string address)
    {
        if (!IPAddress.TryParse(address, out var ip))
        {
            return false;
        }

        if (IPAddress.IsLoopback(ip))
        {
            return true;
        }

        return _networks.Any(network => network.Contains(ip));
    }
}
