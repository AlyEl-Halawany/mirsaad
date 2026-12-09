namespace Mirsaad.Domain.Detection;

public enum HitClassification
{
    Unknown = 0,
    AutomatedScan = 1,
    CredentialMisuse = 2,
    DocumentAccess = 3,
    InsiderRisk = 4
}

public static class HitClassificationNames
{
    public static string Label(this HitClassification classification) => classification switch
    {
        HitClassification.AutomatedScan => "Automated scan",
        HitClassification.CredentialMisuse => "Credential misuse",
        HitClassification.DocumentAccess => "Document access",
        HitClassification.InsiderRisk => "Insider risk",
        HitClassification.Unknown => "Unclassified",
        _ => classification.ToString()
    };

    /// <summary>
    /// Whether the classification describes a person doing something, as opposed to a scanner
    /// tripping over a planted file. Only these raise the incident severity on their own.
    /// </summary>
    public static bool IsDeliberate(this HitClassification classification) => classification is
        HitClassification.CredentialMisuse or HitClassification.InsiderRisk;
}
