namespace Mirsaad.Domain.Tokens;

public enum TokenStatus
{
    Draft = 0,
    Armed = 1,
    Quarantined = 2,
    Retired = 3
}

public static class TokenStatusNames
{
    public static string Label(this TokenStatus status) => status switch
    {
        TokenStatus.Draft => "Draft",
        TokenStatus.Armed => "Armed",
        TokenStatus.Quarantined => "Quarantined",
        TokenStatus.Retired => "Retired",
        _ => status.ToString()
    };

    /// <summary>Only an armed token can raise a hit; the rest are silent by design.</summary>
    public static bool CanDetonate(this TokenStatus status) => status == TokenStatus.Armed;
}
