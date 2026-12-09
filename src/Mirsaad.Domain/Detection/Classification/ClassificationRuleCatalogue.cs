namespace Mirsaad.Domain.Detection.Classification;

/// <summary>The classification rules, with the confidence they carry when they win.</summary>
public sealed record ClassificationRuleInfo(
    IClassificationRule Rule,
    string Confidence,
    string Description);

public static class ClassificationRuleCatalogue
{
    public static IReadOnlyList<ClassificationRuleInfo> All { get; } =
    [
        new(
            new ScannerUserAgentRule(),
            "0.55",
            "The user agent identifies a known scanner, so the token was found by a sweep rather than by a person."),
        new(
            new InternalSourceRule(),
            "0.90",
            "The source address is inside the estate, which points at an insider or a compromised host."),
        new(
            new InteractiveLoginRule(),
            "0.95",
            "Credentials were submitted through a decoy login form. A scanner does not fill a form."),
        new(
            new ServiceCredentialUseRule(),
            "0.88",
            "A planted cloud, database, SSH or API credential was presented to a real authentication surface."),
        new(
            new DocumentBeaconRule(),
            "0.85",
            "The tracking image inside a canary document was fetched, which means the document was opened and rendered."),
        new(
            new SimulationRule(),
            "0.20",
            "A synthetic hit fired from the console so an operator can watch the pipeline work end to end.")
    ];

    public static IReadOnlyList<IClassificationRule> Rules { get; } = All.Select(info => info.Rule).ToList();
}
