namespace Mirsaad.Domain.Detection.Classification;

public interface IClassificationRule
{
    string Name { get; }

    bool Applies(HitSignals signals);

    ClassificationResult Judge(HitSignals signals);
}
