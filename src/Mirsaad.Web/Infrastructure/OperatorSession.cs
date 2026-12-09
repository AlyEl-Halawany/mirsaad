using System.Security.Claims;
using Microsoft.EntityFrameworkCore;
using Mirsaad.Domain.Common;
using Mirsaad.Domain.Identity;
using Mirsaad.Infrastructure.Data;

namespace Mirsaad.Web.Infrastructure;

/// <summary>
/// The signed-in operator, read from the cookie once per request. Pages ask this for a name and a
/// role instead of reaching into claims themselves.
/// </summary>
public sealed class OperatorSession(IHttpContextAccessor accessor, MirsaadDbContext db, IClock clock)
{
    private Operator? _operator;

    public bool IsAuthenticated => accessor.HttpContext?.User.Identity?.IsAuthenticated ?? false;

    public OperatorRole Role =>
        Enum.TryParse<OperatorRole>(accessor.HttpContext?.User.FindFirstValue(ClaimTypes.Role), out var role)
            ? role
            : OperatorRole.Analyst;

    public string DisplayName => accessor.HttpContext?.User.FindFirstValue(ClaimTypes.Name) ?? "unknown";

    public async Task<Operator?> CurrentAsync(CancellationToken cancellationToken = default)
    {
        if (_operator is not null)
        {
            return _operator;
        }

        var id = accessor.HttpContext?.User.FindFirstValue(ClaimTypes.NameIdentifier);
        if (id is null || !Guid.TryParse(id, out var operatorId))
        {
            return null;
        }

        _operator = await db.Operators.FirstOrDefaultAsync(o => o.Id == operatorId, cancellationToken);
        return _operator;
    }

    public async Task<Operator> RequireAsync(CancellationToken cancellationToken = default) =>
        await CurrentAsync(cancellationToken) ?? throw new DomainException("No operator is signed in.");

    public async Task RecordLoginAsync(Operator operatorRecord, CancellationToken cancellationToken = default)
    {
        operatorRecord.RecordLogin(clock.UtcNow);
        await db.SaveChangesAsync(cancellationToken);
    }
}
