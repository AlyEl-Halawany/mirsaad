namespace Mirsaad.Domain.Detection;

public enum HitSourceKind
{
    Webhook = 1,
    DecoyEndpoint = 2,
    CanaryBeacon = 3,
    Simulation = 4
}

public static class HitSourceKindNames
{
    public static string Label(this HitSourceKind kind) => kind switch
    {
        HitSourceKind.Webhook => "Signed webhook",
        HitSourceKind.DecoyEndpoint => "Decoy endpoint",
        HitSourceKind.CanaryBeacon => "Canary beacon",
        HitSourceKind.Simulation => "Test detonation",
        _ => kind.ToString()
    };
}
