namespace Mirsaad.Domain.Correlation;

public interface ICorrelationRule
{
    string Name { get; }

    CorrelationFinding? Evaluate(CorrelationInput input);
}
