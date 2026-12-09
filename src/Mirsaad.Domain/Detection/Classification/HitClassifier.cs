namespace Mirsaad.Domain.Detection.Classification;

/// <summary>
/// Runs every rule that applies and keeps the most confident verdict, but keeps the reasons from
/// all of them so an analyst can see what else the hit looked like.
/// </summary>
public sealed class HitClassifier(IEnumerable<IClassificationRule> rules)
{
    private readonly IReadOnlyList<IClassificationRule> _rules = rules.ToList();

    public ClassificationResult Classify(HitSignals signals)
    {
        var verdicts = _rules
            .Where(rule => rule.Applies(signals))
            .Select(rule => (Rule: rule, Result: rule.Judge(signals)))
            .OrderByDescending(v => v.Result.Confidence)
            .ThenBy(v => v.Rule.Name, StringComparer.Ordinal)
            .ToList();

        if (verdicts.Count == 0)
        {
            return new ClassificationResult(
                HitClassification.Unknown,
                0.3,
                ["no classification rule matched this hit"]);
        }

        var winner = verdicts[0].Result;
        var reasons = verdicts
            .Select(v => v.Result.Reasons.FirstOrDefault() ?? v.Rule.Name)
            .ToList();

        if (signals.RequestsFromSourceInWindow >= 5)
        {
            reasons.Add($"the same source made {signals.RequestsFromSourceInWindow} requests in the last fifteen minutes");
        }

        var confidence = Math.Clamp(
            winner.Confidence + Math.Min(0.08, signals.RequestsFromSourceInWindow * 0.01),
            0,
            1);

        return new ClassificationResult(winner.Classification, Math.Round(confidence, 3), reasons);
    }
}
