namespace SddlWarden;

/// <summary>
/// The SDDL aliases. The machine-independent ones are the 54 that Windows 11 (build 26300)
/// accepts; the oracle tests check every one of them against ConvertStringSidToSidW. The domain-
/// and machine-relative ones need a domain or machine SID to mean anything.
/// </summary>
public static class WellKnownSids
{
    public sealed record SidAlias(string Code, string Name, Sid? Sid, uint Rid = 0, RelativeTo Relative = RelativeTo.None);

    public enum RelativeTo
    {
        None,
        Domain,
        RootDomain,
        Machine,
    }

    public static readonly Sid Everyone = Sid.Parse("S-1-1-0");
    public static readonly Sid CreatorOwner = Sid.Parse("S-1-3-0");
    public static readonly Sid CreatorGroup = Sid.Parse("S-1-3-1");
    public static readonly Sid OwnerRights = Sid.Parse("S-1-3-4");
    public static readonly Sid Anonymous = Sid.Parse("S-1-5-7");
    public static readonly Sid AuthenticatedUsers = Sid.Parse("S-1-5-11");
    public static readonly Sid PrincipalSelf = Sid.Parse("S-1-5-10");
    public static readonly Sid LocalSystem = Sid.Parse("S-1-5-18");
    public static readonly Sid Administrators = Sid.Parse("S-1-5-32-544");
    public static readonly Sid Users = Sid.Parse("S-1-5-32-545");
    public static readonly Sid TrustedInstaller = Sid.Parse("S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464");
    public static readonly Sid AllRestrictedAppPackages = Sid.Parse("S-1-15-2-2");

    public static IReadOnlyList<SidAlias> Aliases { get; } =
    [
        new("AA", @"BUILTIN\Access Control Assistance Operators", Sid.Parse("S-1-5-32-579")),
        new("AC", @"ALL APPLICATION PACKAGES", Sid.Parse("S-1-15-2-1")),
        new("AG", @"BUILTIN\Agent Users", Sid.Parse("S-1-5-32-586")),
        new("AN", @"NT AUTHORITY\ANONYMOUS LOGON", Anonymous),
        new("AO", @"BUILTIN\Account Operators", Sid.Parse("S-1-5-32-548")),
        new("AS", @"Authentication authority asserted identity", Sid.Parse("S-1-18-1")),
        new("AU", @"NT AUTHORITY\Authenticated Users", AuthenticatedUsers),
        new("BA", @"BUILTIN\Administrators", Administrators),
        new("BG", @"BUILTIN\Guests", Sid.Parse("S-1-5-32-546")),
        new("BO", @"BUILTIN\Backup Operators", Sid.Parse("S-1-5-32-551")),
        new("BU", @"BUILTIN\Users", Users),
        new("CD", @"BUILTIN\Certificate Service DCOM Access", Sid.Parse("S-1-5-32-574")),
        new("CG", @"CREATOR GROUP", CreatorGroup),
        new("CO", @"CREATOR OWNER", CreatorOwner),
        new("CY", @"BUILTIN\Cryptographic Operators", Sid.Parse("S-1-5-32-569")),
        new("ED", @"NT AUTHORITY\ENTERPRISE DOMAIN CONTROLLERS", Sid.Parse("S-1-5-9")),
        new("ER", @"BUILTIN\Event Log Readers", Sid.Parse("S-1-5-32-573")),
        new("ES", @"BUILTIN\RDS Endpoint Servers", Sid.Parse("S-1-5-32-576")),
        new("HA", @"BUILTIN\Hyper-V Administrators", Sid.Parse("S-1-5-32-578")),
        new("HI", @"High Mandatory Level", Sid.Parse("S-1-16-12288")),
        new("HO", @"BUILTIN\User Mode Hardware Operators", Sid.Parse("S-1-5-32-584")),
        new("IS", @"BUILTIN\IIS_IUSRS", Sid.Parse("S-1-5-32-568")),
        new("IU", @"NT AUTHORITY\INTERACTIVE", Sid.Parse("S-1-5-4")),
        new("LS", @"NT AUTHORITY\LOCAL SERVICE", Sid.Parse("S-1-5-19")),
        new("LU", @"BUILTIN\Performance Log Users", Sid.Parse("S-1-5-32-559")),
        new("LW", @"Low Mandatory Level", Sid.Parse("S-1-16-4096")),
        new("ME", @"Medium Mandatory Level", Sid.Parse("S-1-16-8192")),
        new("MP", @"Medium Plus Mandatory Level", Sid.Parse("S-1-16-8448")),
        new("MS", @"BUILTIN\RDS Management Servers", Sid.Parse("S-1-5-32-577")),
        new("MU", @"BUILTIN\Performance Monitor Users", Sid.Parse("S-1-5-32-558")),
        new("NO", @"BUILTIN\Network Configuration Operators", Sid.Parse("S-1-5-32-556")),
        new("NS", @"NT AUTHORITY\NETWORK SERVICE", Sid.Parse("S-1-5-20")),
        new("NU", @"NT AUTHORITY\NETWORK", Sid.Parse("S-1-5-2")),
        new("OW", @"OWNER RIGHTS", OwnerRights),
        new("PO", @"BUILTIN\Print Operators", Sid.Parse("S-1-5-32-550")),
        new("PS", @"NT AUTHORITY\SELF", PrincipalSelf),
        new("PU", @"BUILTIN\Power Users", Sid.Parse("S-1-5-32-547")),
        new("RA", @"BUILTIN\RDS Remote Access Servers", Sid.Parse("S-1-5-32-575")),
        new("RC", @"NT AUTHORITY\RESTRICTED", Sid.Parse("S-1-5-12")),
        new("RD", @"BUILTIN\Remote Desktop Users", Sid.Parse("S-1-5-32-555")),
        new("RE", @"BUILTIN\Replicator", Sid.Parse("S-1-5-32-552")),
        new("RM", @"BUILTIN\Remote Management Users", Sid.Parse("S-1-5-32-580")),
        new("RU", @"BUILTIN\Pre-Windows 2000 Compatible Access", Sid.Parse("S-1-5-32-554")),
        new("SH", @"BUILTIN\OpenSSH Users", Sid.Parse("S-1-5-32-585")),
        new("SI", @"System Mandatory Level", Sid.Parse("S-1-16-16384")),
        new("SO", @"BUILTIN\Server Operators", Sid.Parse("S-1-5-32-549")),
        new("SS", @"Service asserted identity", Sid.Parse("S-1-18-2")),
        new("SU", @"NT AUTHORITY\SERVICE", Sid.Parse("S-1-5-6")),
        new("SY", @"NT AUTHORITY\SYSTEM", LocalSystem),
        new("UD", @"NT AUTHORITY\USER MODE DRIVERS", Sid.Parse("S-1-5-84-0-0-0-0-0")),
        new("WD", @"Everyone", Everyone),
        new("WR", @"NT AUTHORITY\WRITE RESTRICTED", Sid.Parse("S-1-5-33")),

        new("LA", @"local Administrator", null, 500, RelativeTo.Machine),
        new("LG", @"local Guest", null, 501, RelativeTo.Machine),
        new("DA", @"Domain Admins", null, 512, RelativeTo.Domain),
        new("DU", @"Domain Users", null, 513, RelativeTo.Domain),
        new("DG", @"Domain Guests", null, 514, RelativeTo.Domain),
        new("DC", @"Domain Computers", null, 515, RelativeTo.Domain),
        new("DD", @"Domain Controllers", null, 516, RelativeTo.Domain),
        new("CA", @"Cert Publishers", null, 517, RelativeTo.Domain),
        new("SA", @"Schema Admins", null, 518, RelativeTo.RootDomain),
        new("EA", @"Enterprise Admins", null, 519, RelativeTo.RootDomain),
        new("PA", @"Group Policy Creator Owners", null, 520, RelativeTo.Domain),
        new("CN", @"Cloneable Domain Controllers", null, 522, RelativeTo.Domain),
        new("AP", @"Protected Users", null, 525, RelativeTo.Domain),
        new("KA", @"Key Admins", null, 526, RelativeTo.Domain),
        new("EK", @"Enterprise Key Admins", null, 527, RelativeTo.RootDomain),
        new("RO", @"Enterprise Read-only Domain Controllers", null, 498, RelativeTo.RootDomain),
        new("RS", @"RAS and IAS Servers", null, 553, RelativeTo.Domain),
    ];

    private static readonly Dictionary<string, SidAlias> ByCode =
        Aliases.ToDictionary(a => a.Code, StringComparer.OrdinalIgnoreCase);

    private static readonly Dictionary<Sid, SidAlias> BySid =
        Aliases.Where(a => a.Sid is not null).ToDictionary(a => a.Sid!);

    internal static SidAlias? Find(string code) => ByCode.GetValueOrDefault(code);

    internal static SidAlias? Find(Sid sid) => BySid.GetValueOrDefault(sid);

    /// <summary>A readable name for a SID: the account it is well known as, if any.</summary>
    public static string? NameOf(Sid sid, SddlOptions? options = null)
    {
        ArgumentNullException.ThrowIfNull(sid);
        if (sid.UnresolvedAlias is not null)
        {
            return Find(sid.UnresolvedAlias)?.Name;
        }
        if (BySid.TryGetValue(sid, out var a))
        {
            return a.Name;
        }
        if (sid.Equals(TrustedInstaller))
        {
            return @"NT SERVICE\TrustedInstaller";
        }
        if (sid.Equals(AllRestrictedAppPackages))
        {
            return "ALL RESTRICTED APPLICATION PACKAGES";
        }
        return options?.RelativeAliasFor(sid)?.Name;
    }
}
