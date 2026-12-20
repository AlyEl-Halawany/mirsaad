using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;
using Mirsaad.Domain.Assets;
using Mirsaad.Domain.Campaigns;
using Mirsaad.Domain.Correlation;
using Mirsaad.Domain.Detection;
using Mirsaad.Domain.Evidence;
using Mirsaad.Domain.Identity;
using Mirsaad.Domain.Incidents;
using Mirsaad.Domain.Playbooks;
using Mirsaad.Domain.Sources;
using Mirsaad.Domain.Tokens;

namespace Mirsaad.Infrastructure.Data.Configurations;

public sealed class CampaignConfiguration : IEntityTypeConfiguration<Campaign>
{
    public void Configure(EntityTypeBuilder<Campaign> builder)
    {
        builder.ToTable("campaigns");
        builder.HasKey(c => c.Id);
        builder.Property(c => c.Name).HasMaxLength(120).IsRequired();
        builder.Property(c => c.Purpose).HasMaxLength(400).IsRequired();
        builder.Property(c => c.Owner).HasMaxLength(120).IsRequired();
        builder.HasIndex(c => c.Name).IsUnique();
    }
}

public sealed class AssetConfiguration : IEntityTypeConfiguration<Asset>
{
    public void Configure(EntityTypeBuilder<Asset> builder)
    {
        builder.ToTable("assets");
        builder.HasKey(a => a.Id);
        builder.Property(a => a.Name).HasMaxLength(120).IsRequired();
        builder.Property(a => a.Identifier).HasMaxLength(200).IsRequired();
        builder.Property(a => a.OwnerTeam).HasMaxLength(120).IsRequired();
        builder.HasIndex(a => a.Name).IsUnique();
    }
}

public sealed class HoneytokenConfiguration : IEntityTypeConfiguration<Honeytoken>
{
    public void Configure(EntityTypeBuilder<Honeytoken> builder)
    {
        builder.ToTable("honeytokens");
        builder.HasKey(t => t.Id);
        builder.Property(t => t.Label).HasMaxLength(160).IsRequired();
        builder.Property(t => t.Tag).HasMaxLength(16).IsRequired();
        builder.Property(t => t.PublicIdentifier).HasMaxLength(200).IsRequired();
        builder.Property(t => t.Fingerprint).HasMaxLength(80).IsRequired();
        builder.Property(t => t.PlacementHint).HasMaxLength(400);
        builder.Property(t => t.Notes).HasMaxLength(800);
        builder.Property(t => t.QuarantineReason).HasMaxLength(400);
        builder.Property(t => t.BeaconPath).HasMaxLength(200);
        builder.HasIndex(t => t.Tag).IsUnique();
        builder.HasIndex(t => t.Fingerprint);
        builder.HasIndex(t => new { t.CampaignId, t.Status });
        builder.Ignore(t => t.DormancyDays);
    }
}

public sealed class HitConfiguration : IEntityTypeConfiguration<Hit>
{
    public void Configure(EntityTypeBuilder<Hit> builder)
    {
        builder.ToTable("hits");
        builder.HasKey(h => h.Id);
        builder.Property(h => h.SourceIp).HasMaxLength(64).IsRequired();
        builder.Property(h => h.UserAgent).HasMaxLength(400);
        builder.Property(h => h.Method).HasMaxLength(12).IsRequired();
        builder.Property(h => h.Path).HasMaxLength(400).IsRequired();
        builder.Property(h => h.DedupeKey).HasMaxLength(200).IsRequired();
        builder.Property(h => h.RawPayload).IsRequired();
        builder.Ignore(h => h.UserAgentShort);
        builder.HasIndex(h => h.DedupeKey).IsUnique();
        builder.HasIndex(h => new { h.TokenId, h.OccurredAt });
        builder.HasIndex(h => new { h.SourceIp, h.OccurredAt });
    }
}

public sealed class IncidentConfiguration : IEntityTypeConfiguration<Incident>
{
    public void Configure(EntityTypeBuilder<Incident> builder)
    {
        builder.ToTable("incidents");
        builder.HasKey(i => i.Id);
        builder.Property(i => i.Reference).HasMaxLength(32).IsRequired();
        builder.Property(i => i.Title).HasMaxLength(200).IsRequired();
        builder.Property(i => i.Summary).HasMaxLength(2000);
        builder.Property(i => i.AssigneeName).HasMaxLength(120);
        builder.Property(i => i.Findings)
            .HasConversion(new JsonValueConverter<List<CorrelationFinding>>(), new JsonValueComparer<List<CorrelationFinding>>())
            .HasColumnName("correlation_findings");
        builder.HasIndex(i => i.Reference).IsUnique();
        builder.HasIndex(i => new { i.Status, i.Severity });
        builder.HasMany(i => i.Timeline)
            .WithOne()
            .HasForeignKey(t => t.IncidentId)
            .OnDelete(DeleteBehavior.Cascade);
        builder.Navigation(i => i.Timeline).UsePropertyAccessMode(PropertyAccessMode.Field);
    }
}

public sealed class IncidentTimelineConfiguration : IEntityTypeConfiguration<IncidentTimelineEntry>
{
    public void Configure(EntityTypeBuilder<IncidentTimelineEntry> builder)
    {
        builder.ToTable("incident_timeline");
        builder.HasKey(t => t.Id);
        builder.Property(t => t.Kind).HasMaxLength(32).IsRequired();
        builder.Property(t => t.Message).HasMaxLength(2000).IsRequired();
        builder.Property(t => t.Actor).HasMaxLength(120);
        builder.HasIndex(t => new { t.IncidentId, t.At });
    }
}

public sealed class EvidenceItemConfiguration : IEntityTypeConfiguration<EvidenceItem>
{
    public void Configure(EntityTypeBuilder<EvidenceItem> builder)
    {
        builder.ToTable("evidence_items");
        builder.HasKey(e => e.Id);
        builder.Property(e => e.Kind).HasMaxLength(40).IsRequired();
        builder.Property(e => e.Description).HasMaxLength(400).IsRequired();
        builder.Property(e => e.Content).IsRequired();
        builder.Property(e => e.ContentHash).HasMaxLength(64).IsRequired();
        builder.HasIndex(e => new { e.IncidentId, e.Position }).IsUnique();
    }
}

public sealed class PlaybookConfiguration : IEntityTypeConfiguration<Playbook>
{
    public void Configure(EntityTypeBuilder<Playbook> builder)
    {
        builder.ToTable("playbooks");
        builder.HasKey(p => p.Id);
        builder.Property(p => p.Slug).HasMaxLength(80).IsRequired();
        builder.Property(p => p.Name).HasMaxLength(160).IsRequired();
        builder.Property(p => p.Description).HasMaxLength(600).IsRequired();
        builder.Property(p => p.AppliesTo)
            .HasConversion(new JsonValueConverter<List<TokenKind>>(), new JsonValueComparer<List<TokenKind>>())
            .HasColumnName("applies_to");
        builder.HasIndex(p => p.Slug).IsUnique();
        builder.HasMany(p => p.Steps)
            .WithOne()
            .HasForeignKey(s => s.PlaybookId)
            .OnDelete(DeleteBehavior.Cascade);
        builder.Navigation(p => p.Steps).UsePropertyAccessMode(PropertyAccessMode.Field);
    }
}

public sealed class PlaybookStepConfiguration : IEntityTypeConfiguration<PlaybookStep>
{
    public void Configure(EntityTypeBuilder<PlaybookStep> builder)
    {
        builder.ToTable("playbook_steps");
        builder.HasKey(s => s.Id);
        builder.Property(s => s.Action).HasMaxLength(60).IsRequired();
        builder.Property(s => s.Title).HasMaxLength(160).IsRequired();
        builder.Property(s => s.Description).HasMaxLength(600);
        builder.HasIndex(s => new { s.PlaybookId, s.Position }).IsUnique();
    }
}

public sealed class PlaybookRunConfiguration : IEntityTypeConfiguration<PlaybookRun>
{
    public void Configure(EntityTypeBuilder<PlaybookRun> builder)
    {
        builder.ToTable("playbook_runs");
        builder.HasKey(r => r.Id);
        builder.Property(r => r.AbortReason).HasMaxLength(600);
        builder.HasIndex(r => new { r.IncidentId, r.StartedAt });
        builder.HasMany(r => r.Steps)
            .WithOne()
            .HasForeignKey(s => s.PlaybookRunId)
            .OnDelete(DeleteBehavior.Cascade);
        builder.Navigation(r => r.Steps).UsePropertyAccessMode(PropertyAccessMode.Field);
        builder.Ignore(r => r.AwaitingStep);
    }
}

public sealed class PlaybookStepRunConfiguration : IEntityTypeConfiguration<PlaybookStepRun>
{
    public void Configure(EntityTypeBuilder<PlaybookStepRun> builder)
    {
        builder.ToTable("playbook_step_runs");
        builder.HasKey(s => s.Id);
        builder.Property(s => s.Action).HasMaxLength(60).IsRequired();
        builder.Property(s => s.Title).HasMaxLength(160).IsRequired();
        builder.Property(s => s.DecidedBy).HasMaxLength(120);
        builder.Property(s => s.DecisionNote).HasMaxLength(600);
        builder.Property(s => s.Output).HasMaxLength(2000);
        builder.Property(s => s.Error).HasMaxLength(1000);
        builder.HasIndex(s => new { s.PlaybookRunId, s.Position }).IsUnique();
    }
}

public sealed class IngestSourceConfiguration : IEntityTypeConfiguration<IngestSource>
{
    public void Configure(EntityTypeBuilder<IngestSource> builder)
    {
        builder.ToTable("ingest_sources");
        builder.HasKey(s => s.Id);
        builder.Property(s => s.Name).HasMaxLength(120).IsRequired();
        builder.Property(s => s.Slug).HasMaxLength(60).IsRequired();
        builder.Property(s => s.NormalizerKey).HasMaxLength(60).IsRequired();
        builder.Property(s => s.SigningSecret).HasMaxLength(200).IsRequired();
        builder.Ignore(s => s.MaskedSecret);
        builder.HasIndex(s => s.Slug).IsUnique();
    }
}

public sealed class OperatorConfiguration : IEntityTypeConfiguration<Operator>
{
    public void Configure(EntityTypeBuilder<Operator> builder)
    {
        builder.ToTable("operators");
        builder.HasKey(o => o.Id);
        builder.Property(o => o.Email).HasMaxLength(200).IsRequired();
        builder.Property(o => o.DisplayName).HasMaxLength(120).IsRequired();
        builder.Property(o => o.PasswordHash).HasMaxLength(400).IsRequired();
        builder.HasIndex(o => o.Email).IsUnique();
    }
}

public sealed class BlockedSourceConfiguration : IEntityTypeConfiguration<BlockedSource>
{
    public void Configure(EntityTypeBuilder<BlockedSource> builder)
    {
        builder.ToTable("blocked_sources");
        builder.HasKey(b => b.Id);
        builder.Property(b => b.SourceIp).HasMaxLength(64).IsRequired();
        builder.Property(b => b.Reason).HasMaxLength(400).IsRequired();
        builder.Property(b => b.BlockedBy).HasMaxLength(120).IsRequired();
        builder.HasIndex(b => b.SourceIp);
    }
}

public sealed class RotationTaskConfiguration : IEntityTypeConfiguration<RotationTask>
{
    public void Configure(EntityTypeBuilder<RotationTask> builder)
    {
        builder.ToTable("rotation_tasks");
        builder.HasKey(r => r.Id);
        builder.Property(r => r.Reason).HasMaxLength(400).IsRequired();
        builder.HasIndex(r => r.Status);
    }
}

public sealed class ReplayKeyConfiguration : IEntityTypeConfiguration<ReplayKey>
{
    public void Configure(EntityTypeBuilder<ReplayKey> builder)
    {
        builder.ToTable("replay_keys");
        builder.HasKey(r => r.Key);
        builder.Property(r => r.Key).HasMaxLength(200);
    }
}

public sealed class SourceProfileConfiguration : IEntityTypeConfiguration<SourceProfile>
{
    public void Configure(EntityTypeBuilder<SourceProfile> builder)
    {
        builder.ToTable("source_profiles");
        builder.HasKey(p => p.Id);
        builder.Property(p => p.Address).HasMaxLength(64).IsRequired();
        builder.Property(p => p.Prefix).HasMaxLength(64).IsRequired();
        builder.Property(p => p.SharedReason).HasMaxLength(400);
        builder.Property(p => p.Tokens)
            .HasConversion(new JsonValueConverter<List<Guid>>(), new JsonValueComparer<List<Guid>>())
            .HasColumnName("tokens");
        builder.Property(p => p.Campaigns)
            .HasConversion(new JsonValueConverter<List<Guid>>(), new JsonValueComparer<List<Guid>>())
            .HasColumnName("campaigns");
        builder.Property(p => p.Agents)
            .HasConversion(new JsonValueConverter<List<string>>(), new JsonValueComparer<List<string>>())
            .HasColumnName("agents");
        builder.Property(p => p.InteractiveAgents)
            .HasConversion(new JsonValueConverter<List<string>>(), new JsonValueComparer<List<string>>())
            .HasColumnName("interactive_agents");
        builder.HasIndex(p => p.Address).IsUnique();
        builder.HasIndex(p => p.Prefix);
    }
}

public sealed class EvidenceSealConfiguration : IEntityTypeConfiguration<EvidenceSeal>
{
    public void Configure(EntityTypeBuilder<EvidenceSeal> builder)
    {
        builder.ToTable("evidence_seals");
        builder.HasKey(s => s.Id);
        builder.Property(s => s.ManifestRoot).HasMaxLength(80).IsRequired();
        builder.Property(s => s.ManifestSignature).HasMaxLength(80).IsRequired();
        builder.Property(s => s.CaseDigest).HasMaxLength(80).IsRequired();
        builder.Property(s => s.LeafHashes)
            .HasConversion(new JsonValueConverter<List<string>>(), new JsonValueComparer<List<string>>())
            .HasColumnName("leaf_hashes")
            .IsRequired();
        builder.Property(s => s.ContentHashes)
            .HasConversion(new JsonValueConverter<List<string>>(), new JsonValueComparer<List<string>>())
            .HasColumnName("content_hashes")
            .IsRequired();
        builder.Ignore(s => s.LeafCount);
        builder.HasIndex(s => s.IncidentId).IsUnique();
    }
}
