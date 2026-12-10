namespace SddlWarden.Analysis;

public enum Severity
{
    Info,
    Low,
    Medium,
    High,
    Critical,
}

public sealed record Rule(string Id, Severity Severity, string Title, string Description);

/// <summary>
/// The rule catalogue. Severity follows one rubric (README, "Severity"): critical when any
/// member of a broad group, or any non-administrator, can take the object over or reach SYSTEM
/// or domain secrets through it; high when they can change what it holds or act on one account;
/// medium when the risk depends on a combination of group memberships or on a delegation that
/// may be intended; low for an ACL that does not do what it says but grants nobody extra; info
/// for facts worth knowing.
/// </summary>
public static class Rules
{
    public static readonly Rule NullDacl = new(
        "SW101", Severity.Critical, "NULL DACL",
        "The descriptor has a DACL of NO_ACCESS_CONTROL: there is no list, so every caller, anonymous included, gets full control. An empty DACL (D: with no ACEs) is the opposite and denies everyone.");

    public static readonly Rule BroadControl = new(
        "SW102", Severity.Critical, "Broad group can change permissions or take ownership",
        "A broad group (Everyone, Authenticated Users, Users, Domain Users, Guests, Anonymous, Interactive, Network, Domain Computers, the app package groups) holds WRITE_DAC or WRITE_OWNER, directly, through GENERIC_ALL, or by owning the object. Either one lets every member grant themselves full control.");

    public static readonly Rule BroadWrite = new(
        "SW103", Severity.High, "Broad group can modify the object",
        "A broad group can write or delete the object: write or append data and delete for a file; add files, add subdirectories and delete children for a directory; set values, create subkeys and delete for a registry key; write every property or delete for a directory object. GENERIC_WRITE and GENERIC_ALL are mapped first, so they count here.");

    public static readonly Rule ServiceConfig = new(
        "SW104", Severity.Critical, "Non-administrator can reconfigure a service",
        "A principal outside the administrators (SYSTEM, Administrators, the operator groups, TrustedInstaller) holds SERVICE_CHANGE_CONFIG, or WRITE_DAC or WRITE_OWNER with which to grant it. Changing a service's binary path runs code as the service account, usually LocalSystem.");

    public static readonly Rule DcSync = new(
        "SW105", Severity.Critical, "Non-administrator can replicate directory secrets (DCSync)",
        "A principal outside the privileged groups holds both DS-Replication-Get-Changes and DS-Replication-Get-Changes-All, through those extended rights, all extended rights, or GENERIC_ALL. On a domain head that is enough to pull every password hash, krbtgt's included.");

    public static readonly Rule ForcePassword = new(
        "SW106", Severity.High, "Non-administrator can reset a password",
        "A principal outside the privileged groups holds User-Force-Change-Password, through that extended right, all extended rights, or GENERIC_ALL. It sets the account's password without knowing the old one.");

    public static readonly Rule MemberWrite = new(
        "SW107", Severity.High, "Non-administrator can change group membership",
        "A principal outside the privileged groups can write the member attribute (WRITE_PROPERTY on it or on every property) or add itself (the Self-Membership validated write). Critical when the group is itself privileged, which sddlwarden knows from the label or from Get-ADObject's objectSid or name.");

    public static readonly Rule DirectoryTakeover = new(
        "SW108", Severity.Medium, "Delegated control of a directory object",
        "A named user or group outside the privileged ones holds WRITE_DAC or WRITE_OWNER on a directory object, which is full control in two steps. Delegation is sometimes intended; this lists it so that someone checks.");

    public static readonly Rule NonCanonical = new(
        "SW109", Severity.Low, "ACEs out of canonical order",
        "Windows reads ACEs in the order written and stops counting a right once it is granted or denied. Canonical order puts explicit denies before explicit allows and explicit ACEs before inherited ones; the tools that edit ACLs assume it. Medium when the written order changes what some caller gets (the finding names the two ACEs and the rights), low when it changes nothing.");

    public static readonly Rule IneffectiveDeny = new(
        "SW110", Severity.Low, "Deny ACE that never takes effect",
        "Every right the deny names has already been granted, by an earlier ACE or by ownership, to a SID that everyone matching the deny also holds, or the deny names CREATOR OWNER or CREATOR GROUP on the object itself, or no rights at all. A deny only removes rights not granted before it. Inherited ACEs are left to the parent, where they can be fixed.");

    public static readonly Rule GrantsNothing = new(
        "SW111", Severity.Low, "ACE that grants nothing",
        "An allow ACE that changes no one's access: its rights were already granted or denied by earlier ACEs to SIDs that everyone it matches also holds, or it names CREATOR OWNER or CREATOR GROUP without inherit-only, or it grants no rights once generic rights are mapped. Judged on the object itself; inherited ACEs are left to the parent.");

    public static readonly Rule EmptyDacl = new(
        "SW112", Severity.Info, "Empty DACL",
        "The DACL has no ACEs that apply to the object, so no one has access except the owner, who keeps READ_CONTROL and WRITE_DAC.");

    public static IReadOnlyList<Rule> All { get; } =
        [NullDacl, BroadControl, BroadWrite, ServiceConfig, DcSync, ForcePassword, MemberWrite, DirectoryTakeover, NonCanonical, IneffectiveDeny, GrantsNothing, EmptyDacl];
}
