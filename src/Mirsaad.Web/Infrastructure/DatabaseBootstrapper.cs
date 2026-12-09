using Microsoft.EntityFrameworkCore;
using Mirsaad.Infrastructure.Configuration;
using Mirsaad.Infrastructure.Data;
using Mirsaad.Infrastructure.Seeding;

namespace Mirsaad.Web.Infrastructure;

public static class DatabaseBootstrapper
{
    /// <summary>
    /// Creates the schema. PostgreSQL gets migrations because that is the deployment path; SQLite,
    /// which is the one-command local path and the test provider, gets the model directly.
    /// </summary>
    public static async Task InitialiseDatabaseAsync(this IServiceProvider services, IConfiguration configuration)
    {
        using var scope = services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<MirsaadDbContext>();
        var provider = configuration["Database:Provider"] ?? "sqlite";

        if (string.Equals(provider, "postgres", StringComparison.OrdinalIgnoreCase))
        {
            await db.Database.MigrateAsync();
            return;
        }

        await db.Database.EnsureCreatedAsync();
    }

    /// <summary>
    /// Seeds the demo estate once. The seeder refuses to run when an operator already exists, so a
    /// restart never duplicates the history.
    /// </summary>
    public static async Task SeedDemoEstateAsync(this IServiceProvider services, IConfiguration configuration)
    {
        var options = services.GetRequiredService<MirsaadOptions>();
        if (string.Equals(options.SeedDemoData, "false", StringComparison.OrdinalIgnoreCase))
        {
            return;
        }

        using var scope = services.CreateScope();
        var seeder = scope.ServiceProvider.GetRequiredService<DemoDataSeeder>();
        await seeder.SeedAsync();
    }
}

/// <summary>
/// Keeps the demo detonation button from being held down. One detonation per token per cooldown, in
/// memory, because it is a demo affordance and not a security control.
/// </summary>
public sealed class IngestionRateLimiter
{
    private readonly Dictionary<Guid, DateTime> _last = [];
    private readonly Lock _gate = new();

    public bool TryTake(Guid tokenId, DateTime now, TimeSpan cooldown)
    {
        lock (_gate)
        {
            if (_last.TryGetValue(tokenId, out var last) && now - last < cooldown)
            {
                return false;
            }

            _last[tokenId] = now;
            return true;
        }
    }
}
