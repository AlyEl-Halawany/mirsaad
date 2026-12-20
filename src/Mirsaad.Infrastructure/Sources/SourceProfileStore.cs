using Microsoft.EntityFrameworkCore;
using Mirsaad.Domain.Sources;
using Mirsaad.Infrastructure.Data;

namespace Mirsaad.Infrastructure.Sources;

/// <summary>
/// Loads the reputation record for an address, creating it on first contact. The insert is committed
/// on its own so two instances meeting a new address at the same moment cannot both fail the whole
/// ingestion: the loser of the race reloads the row the winner wrote.
/// </summary>
public sealed class SourceProfileStore(MirsaadDbContext db)
{
    public async Task<SourceProfile> GetOrCreateAsync(SourceAddress address, DateTime at, CancellationToken cancellationToken = default)
    {
        var existing = await db.SourceProfiles
            .FirstOrDefaultAsync(p => p.Address == address.Address, cancellationToken);

        if (existing is not null)
        {
            return existing;
        }

        var profile = new SourceProfile(address, at);
        db.SourceProfiles.Add(profile);

        try
        {
            await db.SaveChangesAsync(cancellationToken);
            return profile;
        }
        catch (DbUpdateException)
        {
            db.Entry(profile).State = EntityState.Detached;
            return await db.SourceProfiles.FirstAsync(p => p.Address == address.Address, cancellationToken);
        }
    }
}
