using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata;
using Mirsaad.Domain.Assets;
using Mirsaad.Domain.Campaigns;
using Mirsaad.Domain.Detection;
using Mirsaad.Domain.Evidence;
using Mirsaad.Domain.Identity;
using Mirsaad.Domain.Incidents;
using Mirsaad.Domain.Playbooks;
using Mirsaad.Domain.Sources;
using Mirsaad.Domain.Tokens;

namespace Mirsaad.Infrastructure.Data;

public sealed class MirsaadDbContext(DbContextOptions<MirsaadDbContext> options) : DbContext(options)
{
    public DbSet<Campaign> Campaigns => Set<Campaign>();

    public DbSet<Asset> Assets => Set<Asset>();

    public DbSet<Honeytoken> Tokens => Set<Honeytoken>();

    public DbSet<Hit> Hits => Set<Hit>();

    public DbSet<Incident> Incidents => Set<Incident>();

    public DbSet<IncidentTimelineEntry> IncidentTimeline => Set<IncidentTimelineEntry>();

    public DbSet<EvidenceItem> EvidenceItems => Set<EvidenceItem>();

    public DbSet<Playbook> Playbooks => Set<Playbook>();

    public DbSet<PlaybookStep> PlaybookSteps => Set<PlaybookStep>();

    public DbSet<PlaybookRun> PlaybookRuns => Set<PlaybookRun>();

    public DbSet<PlaybookStepRun> PlaybookStepRuns => Set<PlaybookStepRun>();

    public DbSet<IngestSource> Sources => Set<IngestSource>();

    public DbSet<Operator> Operators => Set<Operator>();

    public DbSet<BlockedSource> BlockedSources => Set<BlockedSource>();

    public DbSet<RotationTask> RotationTasks => Set<RotationTask>();

    public DbSet<ReplayKey> ReplayKeys => Set<ReplayKey>();

    public DbSet<SourceProfile> SourceProfiles => Set<SourceProfile>();

    public DbSet<EvidenceSeal> EvidenceSeals => Set<EvidenceSeal>();

    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        modelBuilder.ApplyConfigurationsFromAssembly(typeof(MirsaadDbContext).Assembly);

        // Every id in this model is assigned by the domain in its constructor, so nothing is
        // database-generated. Saying so explicitly stops EF guessing that a set key means an
        // existing row, which is what turns an insert into a failing update.
        foreach (var entityType in modelBuilder.Model.GetEntityTypes())
        {
            foreach (var property in entityType.GetProperties())
            {
                if (property.ClrType == typeof(Guid))
                {
                    property.ValueGenerated = ValueGenerated.Never;
                }
            }
        }

        base.OnModelCreating(modelBuilder);
    }
}
