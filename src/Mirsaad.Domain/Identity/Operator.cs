using Mirsaad.Domain.Common;

namespace Mirsaad.Domain.Identity;

public sealed class Operator
{
    private Operator()
    {
    }

    public Operator(string email, string displayName, OperatorRole role, string passwordHash, DateTime createdAt)
    {
        if (string.IsNullOrWhiteSpace(email) || !email.Contains('@'))
        {
            throw new DomainException("An operator needs an email address.");
        }

        Id = Guid.NewGuid();
        Email = email.Trim().ToLowerInvariant();
        DisplayName = displayName.Trim();
        Role = role;
        PasswordHash = passwordHash;
        CreatedAt = createdAt;
    }

    public Guid Id { get; private set; }

    public string Email { get; private set; } = string.Empty;

    public string DisplayName { get; private set; } = string.Empty;

    public OperatorRole Role { get; private set; }

    public string PasswordHash { get; private set; } = string.Empty;

    public DateTime CreatedAt { get; private set; }

    public DateTime? LastLoginAt { get; private set; }

    public void RecordLogin(DateTime at) => LastLoginAt = at;

    public void ChangePassword(string passwordHash) => PasswordHash = passwordHash;

    public void ChangeRole(OperatorRole role) => Role = role;
}
