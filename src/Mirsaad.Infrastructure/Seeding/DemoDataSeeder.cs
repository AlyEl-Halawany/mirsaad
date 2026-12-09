using Mirsaad.Infrastructure.Data;
using Microsoft.EntityFrameworkCore;
using Mirsaad.Domain.Assets;
using Mirsaad.Domain.Campaigns;
using Mirsaad.Domain.Detection;
using Mirsaad.Domain.Identity;
using Mirsaad.Domain.Incidents;
using Mirsaad.Domain.Playbooks;
using Mirsaad.Domain.Tokens;
using Mirsaad.Domain.Detection;
using Mirsaad.Infrastructure.Composition;
using Mirsaad.Infrastructure.Configuration;
using Mirsaad.Infrastructure.Security;
using Mirsaad.Infrastructure.Time;

namespace Mirsaad.Infrastructure.Seeding;

/// <summary>
/// The estate the demo runs against: three campaigns, eight assets, forty planted tokens, the three
/// response playbooks, the ingestion sources, and two weeks of hits that produce incidents in
/// different states. Everything here goes through the real ingestion pipeline, so the seeded data
/// exercises the same code an operator would.
/// </summary>
public sealed partial class DemoDataSeeder(
    MirsaadDbContext db,
    CredentialFactory credentials,
    PasswordHasher passwordHasher,
    MirsaadOptions options,
    Domain.Common.IClock clock)
{
    public const string DemoPassword = "mirsaad1234";

    private readonly Dictionary<Guid, (Honeytoken Token, GeneratedCredential Credential)> _planted = [];

    public async Task SeedAsync(CancellationToken cancellationToken = default)
    {
        if (await db.Operators.AnyAsync(cancellationToken))
        {
            return;
        }

        SeedOperators();
        var (finance, pipeline, vendor) = SeedCampaigns();
        var assets = SeedAssets();
        SeedPlaybooks();
        var sources = SeedSources();
        SeedTokens(finance, pipeline, vendor, assets);
        await db.SaveChangesAsync(cancellationToken);

        var storyClock = new StoryClock(clock.UtcNow);
        var detection = MirsaadPipeline.Create(db, options, storyClock, new NullLiveNotifier());
        await SeedStoryAsync(detection, storyClock, sources, cancellationToken);
    }

    private void SeedOperators()
    {
        var hash = passwordHasher.Hash(DemoPassword);
        db.Operators.AddRange(
            new Operator("analyst@mirsaad.test", "Nadia Fahmy", OperatorRole.Analyst, hash, clock.UtcNow.AddDays(-120)),
            new Operator("responder@mirsaad.test", "Tarek Mansour", OperatorRole.Responder, hash, clock.UtcNow.AddDays(-120)),
            new Operator("aly@mirsaad.test", "Aly ElHalawany", OperatorRole.Admin, hash, clock.UtcNow.AddDays(-150)));
    }

    private (Campaign Finance, Campaign Pipeline, Campaign Vendor) SeedCampaigns()
    {
        var finance = new Campaign(
            "Finance share bait",
            "Fake settlement spreadsheets and service credentials on the finance share, to catch anyone reading files they were not sent.",
            "Finance systems",
            clock.UtcNow.AddDays(-46));
        finance.Activate(clock.UtcNow.AddDays(-46));

        var pipeline = new Campaign(
            "Build pipeline canaries",
            "Planted cloud keys, deploy tokens and SSH keys in the repository and CI runners, to catch credential theft that shows up as an authentication rather than a file read.",
            "Platform engineering",
            clock.UtcNow.AddDays(-61));
        pipeline.Activate(clock.UtcNow.AddDays(-61));

        var vendor = new Campaign(
            "Vendor mailbox watch",
            "Decoy procurement mailboxes, a reporting database credential and a jump host key, to catch lateral movement out of the vendor mail flow.",
            "Procurement",
            clock.UtcNow.AddDays(-33));
        vendor.Activate(clock.UtcNow.AddDays(-33));

        db.Campaigns.AddRange(finance, pipeline, vendor);
        return (finance, pipeline, vendor);
    }

    private Dictionary<string, Asset> SeedAssets()
    {
        var assets = new[]
        {
            new Asset("fs-fin-01", AssetKind.FileShare, @"\\fs-fin-01\settlements$", "Finance systems", AssetCriticality.Crown),
            new Asset("fs-legal", AssetKind.FileShare, @"\\fs-legal\contracts$", "Legal", AssetCriticality.Elevated),
            new Asset("git-server", AssetKind.Repository, "git.internal/platform", "Platform engineering", AssetCriticality.Crown),
            new Asset("ci-runner-03", AssetKind.Host, "ci-runner-03.platform.internal", "Platform engineering", AssetCriticality.Elevated),
            new Asset("aws-prod", AssetKind.CloudAccount, "arn:aws:iam::4417-8823-9014", "Platform engineering", AssetCriticality.Crown),
            new Asset("db-reporting", AssetKind.Database, "reporting-ro.internal:5432", "Data", AssetCriticality.Elevated),
            new Asset("mbx-procurement", AssetKind.Mailbox, "procurement@vendor-mail.internal", "Procurement", AssetCriticality.Standard),
            new Asset("jump-01", AssetKind.Host, "jump-01.corp.internal", "IT operations", AssetCriticality.Elevated)
        };

        db.Assets.AddRange(assets);
        return assets.ToDictionary(a => a.Name, a => a);
    }

    private void SeedPlaybooks()
    {
        var credentialTouched = new Playbook(
            "credential-touched",
            "Credential touched",
            "Snapshot the evidence, quarantine the credential, page on-call, then wait for a responder before blocking the source or touching anything else.",
            IncidentSeverity.High,
            [
                new PlaybookStep(1, "snapshot-evidence", "Snapshot the evidence", description: "Hash the hit payloads into the case file."),
                new PlaybookStep(2, "quarantine-token", "Quarantine the token", description: "Stop the detonated credential raising further hits."),
                new PlaybookStep(3, "notify-on-call", "Page on-call"),
                new PlaybookStep(4, "block-source-ip", "Block the source address", requiresApproval: true, approverRole: OperatorRole.Responder, description: "Writes a block decision the firewall sync picks up."),
                new PlaybookStep(5, "rotate-adjacent-credentials", "Open rotation tasks for neighbours", requiresApproval: true, approverRole: OperatorRole.Responder, description: "Every other armed credential on the same asset.")
            ],
            [TokenKind.AwsAccessKey, TokenKind.DatabaseCredential, TokenKind.ApiBearerToken, TokenKind.SshPrivateKey, TokenKind.DecoyServiceEndpoint]);

        var documentOpened = new Playbook(
            "document-opened",
            "Canary document opened",
            "A canary document was rendered. Snapshot it, tell the owner, and ask them to confirm whether the recipient was supposed to have it.",
            IncidentSeverity.Medium,
            [
                new PlaybookStep(1, "snapshot-evidence", "Snapshot the evidence"),
                new PlaybookStep(2, "notify-on-call", "Tell the duty analyst"),
                new PlaybookStep(3, "request-owner-review", "Ask the asset owner to confirm the recipient")
            ],
            [TokenKind.CanaryDocument]);

        var decoyLogin = new Playbook(
            "decoy-login-attempt",
            "Decoy login used",
            "Someone submitted credentials to a decoy service. Snapshot, page, then hold the block and the rotation for a responder.",
            IncidentSeverity.High,
            [
                new PlaybookStep(1, "snapshot-evidence", "Snapshot the evidence"),
                new PlaybookStep(2, "notify-on-call", "Page on-call"),
                new PlaybookStep(3, "block-source-ip", "Block the source address", requiresApproval: true, approverRole: OperatorRole.Responder),
                new PlaybookStep(4, "rotate-adjacent-credentials", "Open rotation tasks", requiresApproval: true, approverRole: OperatorRole.Responder)
            ],
            [TokenKind.DecoyServiceEndpoint]);

        db.Playbooks.AddRange(credentialTouched, documentOpened, decoyLogin);
    }

    private Dictionary<string, IngestSource> SeedSources()
    {
        var sources = new[]
        {
            new IngestSource("CloudTrail production", "cloudtrail-prod", "aws-cloudtrail", "whsec_ct_" + Guid.NewGuid().ToString("N")[..24], clock.UtcNow.AddDays(-60)),
            new IngestSource("Paste and breach monitor", "paste-monitor", "generic-credential", "whsec_pm_" + Guid.NewGuid().ToString("N")[..24], clock.UtcNow.AddDays(-40)),
            new IngestSource("Database audit log", "db-audit", "generic-credential", "whsec_db_" + Guid.NewGuid().ToString("N")[..24], clock.UtcNow.AddDays(-30))
        };

        db.Sources.AddRange(sources);
        return sources.ToDictionary(s => s.Slug, s => s);
    }

    private void SeedTokens(Campaign finance, Campaign pipeline, Campaign vendor, Dictionary<string, Asset> assets)
    {
        // Finance share: documents and the credentials written next to them.
        Plant(finance, assets["fs-fin-01"], TokenKind.CanaryDocument, "FY26 vendor payments spreadsheet", IncidentSeverity.Medium, 44, "Finance$\\settlements\\2026\\vendor-payments-FY26.csv");
        Plant(finance, assets["fs-fin-01"], TokenKind.CanaryDocument, "Q4 payroll reconciliation", IncidentSeverity.Medium, 44, "Finance$\\settlements\\2026\\payroll-reconciliation-Q4.xlsx");
        Plant(finance, assets["fs-fin-01"], TokenKind.CanaryDocument, "Intercompany transfer workbook", IncidentSeverity.High, 40, "Finance$\\settlements\\2026\\intercompany-transfers.xlsx");
        Plant(finance, assets["fs-fin-01"], TokenKind.DatabaseCredential, "Settlement reporting reader", IncidentSeverity.High, 44, "Finance$\\scripts\\settlement-report.ps1");
        Plant(finance, assets["fs-fin-01"], TokenKind.AwsAccessKey, "Archive restore key", IncidentSeverity.High, 44, "Finance$\\scripts\\restore-archive.ps1");
        Plant(finance, assets["fs-fin-01"], TokenKind.ApiBearerToken, "Bank feed API token", IncidentSeverity.High, 38, "Finance$\\scripts\\bank-feed-sync.ps1");
        Plant(finance, assets["fs-fin-01"], TokenKind.DatabaseCredential, "Legacy ledger connector", IncidentSeverity.Medium, 30, "Finance$\\legacy\\ledger-connector.config");
        Plant(finance, assets["fs-fin-01"], TokenKind.CanaryDocument, "Audit committee pack", IncidentSeverity.Medium, 25, "Finance$\\board\\audit-committee-pack.xlsx");
        Plant(finance, assets["fs-legal"], TokenKind.CanaryDocument, "Vendor framework agreement", IncidentSeverity.High, 41, "Legal$\\contracts\\vendor-framework-2026.docx");
        Plant(finance, assets["fs-legal"], TokenKind.CanaryDocument, "Settlement dispute file", IncidentSeverity.Medium, 33, "Legal$\\contracts\\dispute-2026-014.docx");
        Plant(finance, assets["fs-legal"], TokenKind.ApiBearerToken, "Contract repository token", IncidentSeverity.High, 28, "Legal$\\scripts\\contract-export.ps1");
        Plant(finance, assets["fs-legal"], TokenKind.DatabaseCredential, "Contract index reader", IncidentSeverity.Medium, 22, "Legal$\\scripts\\index-rebuild.sh");

        // Build pipeline: keys where a build can pick them up.
        Plant(pipeline, assets["git-server"], TokenKind.AwsAccessKey, "CI deploy key (staging)", IncidentSeverity.Critical, 60, ".github/workflows/deploy.yml history, commit 4f1c9ab");
        Plant(pipeline, assets["git-server"], TokenKind.AwsAccessKey, "Legacy build key", IncidentSeverity.High, 58, "platform/legacy-build/README.md");
        Plant(pipeline, assets["git-server"], TokenKind.ApiBearerToken, "Package registry token", IncidentSeverity.High, 55, "platform/.npmrc.example");
        Plant(pipeline, assets["git-server"], TokenKind.SshPrivateKey, "Deploy key for release host", IncidentSeverity.Critical, 52, "platform/ops/keys/id_rsa (in a committed fixture)");
        Plant(pipeline, assets["git-server"], TokenKind.ApiBearerToken, "SonarQube scanner token", IncidentSeverity.Medium, 47, "platform/ci/sonar.env.example");
        Plant(pipeline, assets["git-server"], TokenKind.DatabaseCredential, "Migration user", IncidentSeverity.High, 44, "platform/db/migrate.sh");
        Plant(pipeline, assets["git-server"], TokenKind.DecoyServiceEndpoint, "Artifactory deploy user", IncidentSeverity.High, 40, "platform/ops/artifactory.md");
        Plant(pipeline, assets["ci-runner-03"], TokenKind.AwsAccessKey, "Runner instance key", IncidentSeverity.High, 50, "/etc/mirsaad/canary/.aws/credentials");
        Plant(pipeline, assets["ci-runner-03"], TokenKind.SshPrivateKey, "Runner host key", IncidentSeverity.High, 49, "/home/build/.ssh/id_rsa");
        Plant(pipeline, assets["ci-runner-03"], TokenKind.DatabaseCredential, "Test database user", IncidentSeverity.Medium, 43, "/home/build/.pgpass");
        Plant(pipeline, assets["aws-prod"], TokenKind.AwsAccessKey, "Read-only reporting key", IncidentSeverity.Critical, 57, "IAM user svc-reporting, key rotated into the bait");
        Plant(pipeline, assets["aws-prod"], TokenKind.AwsAccessKey, "Backup vault key", IncidentSeverity.Critical, 51, "IAM user svc-backup-vault");
        Plant(pipeline, assets["aws-prod"], TokenKind.ApiBearerToken, "Internal billing API token", IncidentSeverity.High, 36, "Secrets Manager entry mirsaad/canary/billing");
        Plant(pipeline, assets["aws-prod"], TokenKind.DatabaseCredential, "Warehouse reader", IncidentSeverity.High, 20, "Secrets Manager entry mirsaad/canary/warehouse");

        // Vendor mail flow: mailboxes, the jump host and the reporting database.
        Plant(vendor, assets["mbx-procurement"], TokenKind.CanaryDocument, "Supplier onboarding form", IncidentSeverity.Medium, 32, "Sent to 14 vendors on 2026-11-08");
        Plant(vendor, assets["mbx-procurement"], TokenKind.CanaryDocument, "Payment terms update", IncidentSeverity.High, 31, "Sent to 9 vendors on 2026-11-09");
        Plant(vendor, assets["mbx-procurement"], TokenKind.DecoyServiceEndpoint, "Supplier portal login", IncidentSeverity.High, 29, "Linked from the vendor onboarding mail");
        Plant(vendor, assets["mbx-procurement"], TokenKind.ApiBearerToken, "Supplier API sandbox token", IncidentSeverity.Medium, 26, "Vendor integration guide attachment");
        Plant(vendor, assets["db-reporting"], TokenKind.DatabaseCredential, "Reporting read-only user", IncidentSeverity.Critical, 33, "/srv/reporting/.env on the reporting host");
        Plant(vendor, assets["db-reporting"], TokenKind.DatabaseCredential, "ETL staging user", IncidentSeverity.High, 27, "/srv/reporting/.env.staging");
        Plant(vendor, assets["db-reporting"], TokenKind.ApiBearerToken, "Metrics exporter token", IncidentSeverity.Medium, 24, "/etc/prometheus/exporter.env");
        Plant(vendor, assets["db-reporting"], TokenKind.DecoyServiceEndpoint, "pgAdmin login", IncidentSeverity.High, 18, "Shared bookmark on the reporting host");
        Plant(vendor, assets["jump-01"], TokenKind.SshPrivateKey, "Jump host admin key", IncidentSeverity.Critical, 34, "/home/ops/.ssh/id_rsa");
        Plant(vendor, assets["jump-01"], TokenKind.DecoyServiceEndpoint, "Jump host console login", IncidentSeverity.High, 30, "Banner login on jump-01:8443");
        Plant(vendor, assets["jump-01"], TokenKind.DatabaseCredential, "Ops inventory user", IncidentSeverity.Medium, 21, "/home/ops/.my.cnf");
        Plant(vendor, assets["jump-01"], TokenKind.AwsAccessKey, "Session helper key", IncidentSeverity.High, 12, "/home/ops/.aws/credentials");
    }

    private void Plant(
        Campaign campaign,
        Asset asset,
        TokenKind kind,
        string label,
        IncidentSeverity severity,
        int armedDaysAgo,
        string placement)
    {
        var tokenId = Guid.NewGuid();
        var credential = credentials.Generate(kind, options.TokenPepper, tokenId);
        var token = new Honeytoken(
            campaign.Id,
            asset.Id,
            kind,
            label,
            credential,
            severity,
            placement,
            createdAt: clock.UtcNow.AddDays(-armedDaysAgo - 1));

        token.Arm(clock.UtcNow.AddDays(-armedDaysAgo));
        db.Tokens.Add(token);
        _planted[token.Id] = (token, credential);
    }
}
