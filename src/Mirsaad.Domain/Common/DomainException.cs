namespace Mirsaad.Domain.Common;

/// <summary>
/// Raised when a domain invariant is broken. The web layer maps it to a 409 so a caller
/// cannot half-apply a change that the domain refuses.
/// </summary>
public sealed class DomainException : Exception
{
    public DomainException(string message) : base(message)
    {
    }
}
