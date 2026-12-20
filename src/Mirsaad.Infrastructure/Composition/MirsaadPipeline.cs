using Mirsaad.Domain.Common;
using Mirsaad.Domain.Correlation;
using Mirsaad.Domain.Detection;
using Mirsaad.Domain.Detection.Classification;
using Mirsaad.Domain.Playbooks;
using Mirsaad.Domain.Tokens;
using Mirsaad.Infrastructure.Configuration;
using Mirsaad.Infrastructure.Data;
using Mirsaad.Infrastructure.Detection;
using Mirsaad.Infrastructure.Playbooks;
using Mirsaad.Infrastructure.Sources;

namespace Mirsaad.Infrastructure.Composition;

/// <summary>
/// One place where the detection pipeline is assembled. The web host resolves it from DI with the
/// system clock and the socket notifier; the demo seeder builds it with a movable clock and a silent
/// notifier. Same objects either way, which is why the seeded history is produced by the real code.
/// </summary>
public sealed class MirsaadPipeline
{
    private MirsaadPipeline()
    {
    }

    public required CredentialRecognizer Recognizer { get; init; }

    public required HitClassifier Classifier { get; init; }

    public required IncidentCorrelator Correlator { get; init; }

    public required PlaybookService Playbooks { get; init; }

    public required HitIngestionService Ingestion { get; init; }

    public static MirsaadPipeline Create(
        MirsaadDbContext db,
        MirsaadOptions options,
        IClock clock,
        ILiveNotifier notifier)
    {
        var recognizer = new CredentialRecognizer(new EfTokenLookup(db));

        var classifier = new HitClassifier(ClassificationRuleCatalogue.Rules);
        var correlator = new IncidentCorrelator(CorrelationRuleCatalogue.Rules);

        var history = new EfHitHistory(db);
        var networks = new NetworkClassifier(options.InternalCidrs);
        var profiles = new SourceProfileStore(db);

        IResponseAction[] actions =
        [
            new SnapshotEvidenceAction(db, clock),
            new QuarantineTokenAction(db, clock),
            new NotifyOnCallAction(db, notifier, clock),
            new BlockSourceIpAction(db, clock),
            new RotateAdjacentCredentialsAction(db, clock),
            new RequestOwnerReviewAction(db, clock)
        ];

        var executor = new PlaybookExecutor(actions);
        var playbooks = new PlaybookService(db, executor, clock, notifier);
        var ingestion = new HitIngestionService(
            db,
            recognizer,
            classifier,
            correlator,
            history,
            networks,
            profiles,
            playbooks,
            clock,
            notifier);

        return new MirsaadPipeline
        {
            Recognizer = recognizer,
            Classifier = classifier,
            Correlator = correlator,
            Playbooks = playbooks,
            Ingestion = ingestion
        };
    }
}
