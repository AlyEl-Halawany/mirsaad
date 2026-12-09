namespace Mirsaad.Domain.Detection.Classification;

public sealed record ClassificationResult(
    HitClassification Classification,
    double Confidence,
    IReadOnlyList<string> Reasons)
{
    public static ClassificationResult Of(HitClassification classification, double confidence, string reason) =>
        new(classification, confidence, [reason]);
}
