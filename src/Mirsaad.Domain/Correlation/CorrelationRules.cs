using Mirsaad.Domain.Detection;
using Mirsaad.Domain.Incidents;

namespace Mirsaad.Domain.Correlation;

/// <summary>
/// Three or more uses of the same token from the same source inside half an hour is a person or a
/// script working the credential, not a one-off sweep.
/// </summary>
public sealed class RepeatAccessRule : ICorrelationRule
{
    public static readonly TimeSpan Window = TimeSpan.FromMinutes(30);

    public string Name => "repeat-access";

    public CorrelationFinding? Evaluate(CorrelationInput input)
    {
        var since = input.Hit.OccurredAt - Window;
        var matches = input.TokenHistory
            .Where(h => h.SourceIp == input.Hit.SourceIp && h.OccurredAt >= since)
            .ToList();

        if (matches.Count < 2)
        {
            return null;
        }

        var total = matches.Count + 1;
        return new CorrelationFinding(
            Name,
            $"{total} uses of this token from {input.Hit.SourceIp} within {Window.TotalMinutes:0} minutes",
            0.2,
            IncidentSeverity.High,
            matches.MaxBy(h => h.OccurredAt)?.HitId);
    }
}

/// <summary>
/// One source touching two different planted tokens means the source is enumerating the estate,
/// which is the difference between an incident and a curiosity.
/// </summary>
public sealed class SameSourceAcrossTokensRule : ICorrelationRule
{
    public static readonly TimeSpan Window = TimeSpan.FromHours(24);

    public string Name => "same-source-across-tokens";

    public CorrelationFinding? Evaluate(CorrelationInput input)
    {
        var since = input.Hit.OccurredAt - Window;
        var others = input.SourceHistory
            .Where(h => h.OccurredAt >= since && h.TokenId != input.Hit.TokenId)
            .GroupBy(h => h.TokenId)
            .Select(g => g.First())
            .ToList();

        if (others.Count == 0)
        {
            return null;
        }

        return new CorrelationFinding(
            Name,
            $"the same source touched {others.Count + 1} distinct tokens in the last {Window.TotalHours:0} hours",
            0.25,
            IncidentSeverity.High,
            others[0].HitId);
    }
}

/// <summary>
/// Tokens from two campaigns reached from one source. A single credential leak does not explain
/// that, so the incident goes critical and the playbook is expected to contain the source.
/// </summary>
public sealed class CrossCampaignRule : ICorrelationRule
{
    public static readonly TimeSpan Window = TimeSpan.FromHours(24);

    public string Name => "cross-campaign";

    public CorrelationFinding? Evaluate(CorrelationInput input)
    {
        var since = input.Hit.OccurredAt - Window;
        var campaigns = input.SourceHistory
            .Where(h => h.OccurredAt >= since)
            .Select(h => h.CampaignId)
            .Append(input.Hit.CampaignId)
            .Distinct()
            .Count();

        if (campaigns < 2)
        {
            return null;
        }

        return new CorrelationFinding(
            Name,
            $"tokens from {campaigns} separate campaigns were reached from one source, so the placement is compromised, not the single credential",
            0.35,
            IncidentSeverity.Critical);
    }
}

/// <summary>
/// A deliberate classification (credential misuse or insider) lifts the incident one step above
/// the severity the token was planted with.
/// </summary>
public sealed class DeliberateUseRule : ICorrelationRule
{
    public string Name => "deliberate-use";

    public CorrelationFinding? Evaluate(CorrelationInput input)
    {
        if (!input.Hit.Classification.IsDeliberate())
        {
            return null;
        }

        return new CorrelationFinding(
            Name,
            $"hit classified as {input.Hit.Classification.Label().ToLowerInvariant()}, which raises the incident above the token's planted severity",
            0.15,
            input.Hit.TokenSeverity.Escalate());
    }
}

/// <summary>
/// A token used within minutes of being armed was found by something already crawling, which is
/// worth recording but does not make the incident worse.
/// </summary>
public sealed class FastFollowRule : ICorrelationRule
{
    public static readonly TimeSpan Window = TimeSpan.FromMinutes(5);

    public string Name => "fast-follow";

    public CorrelationFinding? Evaluate(CorrelationInput input)
    {
        if (input.ArmedAt is not { } armed || input.Hit.OccurredAt - armed > Window)
        {
            return null;
        }

        var minutes = Math.Max(0, (input.Hit.OccurredAt - armed).TotalMinutes);
        return new CorrelationFinding(
            Name,
            $"the token was used {minutes:0.0} minutes after it was armed, so it was discovered by an existing sweep rather than found by hand",
            0.05);
    }
}

/// <summary>
/// A credential that sat silent for a month and was then used is not a stale reference: someone
/// went looking for it.
/// </summary>
public sealed class DormantTokenRule : ICorrelationRule
{
    public static readonly TimeSpan Threshold = TimeSpan.FromDays(30);

    public string Name => "dormant-token";

    public CorrelationFinding? Evaluate(CorrelationInput input)
    {
        if (input.ArmedAt is not { } armed || input.Hit.OccurredAt - armed < Threshold)
        {
            return null;
        }

        var days = (input.Hit.OccurredAt - armed).TotalDays;
        return new CorrelationFinding(
            Name,
            $"the credential sat armed and unused for {days:0} days, so its use was a deliberate find",
            0.1);
    }
}

/// <summary>
/// Use outside the Egyptian working week and working hours. Weak on its own, useful next to
/// another finding.
/// </summary>
public sealed class OffHoursRule : ICorrelationRule
{
    private static readonly TimeZoneInfo Cairo = TimeZoneInfo.FindSystemTimeZoneById("Africa/Cairo");

    public string Name => "off-hours";

    public CorrelationFinding? Evaluate(CorrelationInput input)
    {
        var local = TimeZoneInfo.ConvertTime(Common.Utc.Normalise(input.Hit.OccurredAt), Cairo);
        var workingDay = local.DayOfWeek is not (DayOfWeek.Friday or DayOfWeek.Saturday);
        var workingHour = local.Hour is >= 9 and < 17;

        if (workingDay && workingHour)
        {
            return null;
        }

        return new CorrelationFinding(
            Name,
            $"the hit landed at {local:HH:mm} on {local.DayOfWeek} in Cairo, outside the working week the estate expects",
            0.05);
    }
}
