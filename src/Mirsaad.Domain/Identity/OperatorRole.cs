namespace Mirsaad.Domain.Identity;

/// <summary>
/// What an operator may do. Analysts read and triage; responders can approve the destructive
/// steps of a playbook; admins manage tokens and playbooks.
/// </summary>
public enum OperatorRole
{
    Analyst = 1,
    Responder = 2,
    Admin = 3
}

public static class OperatorRoleNames
{
    public static string Label(this OperatorRole role) => role switch
    {
        OperatorRole.Analyst => "Analyst",
        OperatorRole.Responder => "Responder",
        OperatorRole.Admin => "Admin",
        _ => role.ToString()
    };

    public static bool CanApprove(this OperatorRole role) => role is OperatorRole.Responder or OperatorRole.Admin;

    public static bool CanAdminister(this OperatorRole role) => role is OperatorRole.Admin;
}
