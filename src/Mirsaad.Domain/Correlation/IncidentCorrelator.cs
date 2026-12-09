using Mirsaad.Domain.Incidents;

namespace Mirsaad.Domain.Correlation;

/// <summary>
/// Applies the rules, keeps every finding, and produces the decision the ingestion service acts on.
/// The correlator never writes: it is a pure function of the hit and its history, so the same input
/// always produces the same incident.
/// </summary>
public sealed class IncidentCorrelator(IEnumerable<ICorrelationRule> rules)
{
    private readonly IReadOnlyList<ICorrelationRule> _rules = rules.ToList();

    public CorrelationDecision Evaluate(CorrelationInput input)
    {
        var findings = _rules
            .Select(rule => rule.Evaluate(input))
            .OfType<CorrelationFinding>()
            .OrderBy(f => f.Rule, StringComparer.Ordinal)
            .ToList();

        var severity = findings
            .Where(f => f.EscalateTo is not null)
            .Aggregate(input.Hit.TokenSeverity, (current, f) => current.Max(f.EscalateTo!.Value));

        var score = RiskScore.Calculate(input, findings);
        var summary = findings.Count == 0
            ? $"First use of token {input.Hit.TokenId} from {input.Hit.SourceIp}; no correlation rule matched."
            : string.Join(" ", findings.Select(f => char.ToUpperInvariant(f.Reason[0]) + f.Reason[1..]));

        return new CorrelationDecision(input.OpenIncidentId, severity, score, findings, summary);
    }
}

public static class RiskScore
{
    /// <summary>
    /// Severity sets the floor, every finding adds weight, and the result is capped so a noisy
    /// source cannot make an incident look worse than a confirmed intrusion.
    /// </summary>
    public static double Calculate(CorrelationInput input, IReadOnlyList<CorrelationFinding> findings)
    {
        var score = input.Hit.TokenSeverity.BaseRisk();
        score += findings.Sum(f => f.Weight * 20);

        var distinctTokens = input.SourceHistory.Select(h => h.TokenId).Append(input.Hit.TokenId).Distinct().Count();
        score += Math.Min(10, Math.Max(0, distinctTokens - 1) * 3);

        if (input.SourceIsInternal)
        {
            score += 8;
        }

        return Math.Round(Math.Clamp(score, 1, 100), 1);
    }
}
