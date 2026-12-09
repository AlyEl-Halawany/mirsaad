namespace Mirsaad.Domain.Tokens;

public enum TokenKind
{
    AwsAccessKey = 1,
    DatabaseCredential = 2,
    SshPrivateKey = 3,
    ApiBearerToken = 4,
    CanaryDocument = 5,
    DecoyServiceEndpoint = 6
}

public static class TokenKindNames
{
    public static string Label(this TokenKind kind) => kind switch
    {
        TokenKind.AwsAccessKey => "AWS access key",
        TokenKind.DatabaseCredential => "Database credential",
        TokenKind.SshPrivateKey => "SSH private key",
        TokenKind.ApiBearerToken => "Bearer API token",
        TokenKind.CanaryDocument => "Canary document",
        TokenKind.DecoyServiceEndpoint => "Decoy service credential",
        _ => kind.ToString()
    };

    public static bool IsCredential(this TokenKind kind) => kind is
        TokenKind.AwsAccessKey or TokenKind.DatabaseCredential or
        TokenKind.SshPrivateKey or TokenKind.ApiBearerToken or TokenKind.DecoyServiceEndpoint;
}
