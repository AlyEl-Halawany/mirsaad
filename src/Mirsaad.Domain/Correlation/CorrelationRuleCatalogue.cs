namespace Mirsaad.Domain.Correlation;

/// <summary>
/// The rules the correlator runs, with the wording the console shows. One list feeds the engine and
/// the page, so a rule cannot be described in the console differently from how it behaves.
/// </summary>
public sealed record CorrelationRuleInfo(
    ICorrelationRule Rule,
    string Window,
    string Escalation,
    string Description);

public static class CorrelationRuleCatalogue
{
    public static IReadOnlyList<CorrelationRuleInfo> All { get; } =
    [
        new(
            new RepeatAccessRule(),
            "30 minutes",
            "raises to High",
            "Three or more uses of the same token from the same source inside half an hour. A one-off sweep does not look like this; a person working a credential does."),
        new(
            new SameSourceAcrossTokensRule(),
            "24 hours",
            "raises to High",
            "One source touching two or more distinct planted tokens. The source is enumerating the estate rather than holding one leaked secret."),
        new(
            new CrossCampaignRule(),
            "24 hours",
            "raises to Critical",
            "One source reaching tokens from two separate campaigns. The placement itself is compromised, not a single credential."),
        new(
            new DeliberateUseRule(),
            "per hit",
            "raises one step",
            "The hit was classified as credential misuse or insider risk, which is a person doing something rather than a scanner tripping over a file."),
        new(
            new FastFollowRule(),
            "5 minutes",
            "no change",
            "The token was used within five minutes of being armed. Something already crawling found it, which is worth recording but does not make the case worse."),
        new(
            new DormantTokenRule(),
            "30 days",
            "no change",
            "The credential sat armed and unused for a month before it was used, so it was not a stale reference in an old script."),
        new(
            new OffHoursRule(),
            "per hit",
            "no change",
            "The hit landed outside the Cairo working week. Weak on its own, useful next to another finding.")
    ];

    public static IReadOnlyList<ICorrelationRule> Rules { get; } = All.Select(info => info.Rule).ToList();
}
