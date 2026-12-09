using Mirsaad.Domain.Common;

namespace Mirsaad.Domain.Assets;

public enum AssetKind
{
    Host = 1,
    FileShare = 2,
    Repository = 3,
    Mailbox = 4,
    Database = 5,
    CloudAccount = 6
}

public enum AssetCriticality
{
    Standard = 1,
    Elevated = 2,
    Crown = 3
}

/// <summary>
/// Where a token is planted. Assets are the unit coverage is reported against: a share with
/// eleven tokens and a share with none are different risks, and the console says so.
/// </summary>
public sealed class Asset
{
    private Asset()
    {
    }

    public Asset(string name, AssetKind kind, string identifier, string ownerTeam, AssetCriticality criticality)
    {
        if (string.IsNullOrWhiteSpace(name))
        {
            throw new DomainException("An asset needs a name.");
        }

        Id = Guid.NewGuid();
        Name = name.Trim();
        Kind = kind;
        Identifier = identifier.Trim();
        OwnerTeam = ownerTeam.Trim();
        Criticality = criticality;
    }

    public Guid Id { get; private set; }

    public string Name { get; private set; } = string.Empty;

    public AssetKind Kind { get; private set; }

    public string Identifier { get; private set; } = string.Empty;

    public string OwnerTeam { get; private set; } = string.Empty;

    public AssetCriticality Criticality { get; private set; }
}

public static class AssetKindNames
{
    public static string Label(this AssetKind kind) => kind switch
    {
        AssetKind.Host => "Host",
        AssetKind.FileShare => "File share",
        AssetKind.Repository => "Repository",
        AssetKind.Mailbox => "Mailbox",
        AssetKind.Database => "Database",
        AssetKind.CloudAccount => "Cloud account",
        _ => kind.ToString()
    };
}
