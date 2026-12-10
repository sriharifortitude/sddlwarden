namespace SddlWarden.Analysis;

public enum PrincipalClass
{
    /// <summary>Everyone, or close to it: any signed-in user, any domain user, guests, anonymous.</summary>
    Broad,

    /// <summary>Administrators, SYSTEM, TrustedInstaller, domain controllers and the AD protected groups.</summary>
    Privileged,

    /// <summary>A placeholder that never appears in a token: CREATOR OWNER, CREATOR GROUP.</summary>
    Placeholder,

    /// <summary>Anyone else: a named user or group, a service SID.</summary>
    Other,
}

/// <summary>
/// Who a SID is, for the purpose of judging a grant. A grant to a broad group is a grant to
/// every user; a grant to a privileged one is not a finding; anything else depends on context,
/// which sddlwarden only judges where the right is dangerous on its own (a service's
/// configuration, AD replication, password resets, group membership).
/// </summary>
public static class Principals
{
    private static readonly string[] BroadAliases = ["WD", "AN", "AU", "BU", "BG", "IU", "NU", "AC", "DU", "DG", "DC"];

    private static readonly string[] PrivilegedAliases =
        ["SY", "BA", "AO", "BO", "SO", "PO", "ED", "DA", "EA", "SA", "DD", "RO", "KA", "EK"];

    private static readonly uint[] BroadDomainRids = [513, 514, 515];

    private static readonly uint[] PrivilegedDomainRids = [500, 502, 512, 516, 518, 519, 498, 521, 526, 527];

    public static PrincipalClass Classify(Sid sid)
    {
        ArgumentNullException.ThrowIfNull(sid);
        var code = Code(sid);
        if (code is "CO" or "CG")
        {
            return PrincipalClass.Placeholder;
        }
        if (code is not null && BroadAliases.Contains(code))
        {
            return PrincipalClass.Broad;
        }
        if (code is not null && PrivilegedAliases.Contains(code))
        {
            return PrincipalClass.Privileged;
        }
        if (sid == WellKnownSids.TrustedInstaller)
        {
            return PrincipalClass.Privileged;
        }
        if (sid == WellKnownSids.AllRestrictedAppPackages)
        {
            return PrincipalClass.Broad;
        }
        if (IsDomainSid(sid))
        {
            var rid = sid.SubAuthorities[^1];
            if (BroadDomainRids.Contains(rid))
            {
                return PrincipalClass.Broad;
            }
            if (PrivilegedDomainRids.Contains(rid))
            {
                return PrincipalClass.Privileged;
            }
        }
        return PrincipalClass.Other;
    }

    /// <summary>
    /// The SIDs a caller holding <paramref name="sid"/> holds as well, at the least: Everyone and
    /// Authenticated Users for any signed-in account, Users for Domain Users, and so on. Anonymous
    /// is alone, as it is when Everyone excludes it (the default since Windows XP).
    /// </summary>
    public static IReadOnlySet<Sid> TokenFor(Sid sid)
    {
        ArgumentNullException.ThrowIfNull(sid);
        var set = new HashSet<Sid> { sid };
        var code = Code(sid);
        if (code is "AN" or "AC" || sid == WellKnownSids.AllRestrictedAppPackages)
        {
            return set;
        }
        set.Add(WellKnownSids.Everyone);
        if (code is "WD" or "BG" or "DG" or "NU")
        {
            return set;
        }
        set.Add(WellKnownSids.AuthenticatedUsers);
        if (code is "DU" || (IsDomainSid(sid) && sid.SubAuthorities[^1] == 513))
        {
            set.Add(WellKnownSids.Users);
        }
        return set;
    }

    public static string Describe(Sid sid, SddlOptions? options = null)
    {
        ArgumentNullException.ThrowIfNull(sid);
        var code = Sddl.SddlWriter.FormatSid(sid, options);
        var name = WellKnownSids.NameOf(sid, options);
        if (name is null && IsDomainSid(sid))
        {
            name = sid.SubAuthorities[^1] switch
            {
                500 => "Administrator",
                502 => "krbtgt",
                512 => "Domain Admins",
                513 => "Domain Users",
                514 => "Domain Guests",
                515 => "Domain Computers",
                516 => "Domain Controllers",
                518 => "Schema Admins",
                519 => "Enterprise Admins",
                521 => "Read-only Domain Controllers",
                526 => "Key Admins",
                527 => "Enterprise Key Admins",
                498 => "Enterprise Read-only Domain Controllers",
                _ => null,
            };
        }
        return name is null || name == code ? code : $"{code} ({name})";
    }

    private static readonly string[] PrivilegedGroupNames =
    [
        "Administrators", "Domain Admins", "Enterprise Admins", "Schema Admins", "Account Operators", "Backup Operators",
        "Server Operators", "Print Operators", "Key Admins", "Enterprise Key Admins", "DnsAdmins", "Group Policy Creator Owners",
    ];

    /// <summary>True for the name, or a distinguished name whose first RDN is the name, of a built-in privileged group.</summary>
    public static bool IsPrivilegedGroupName(string name)
    {
        ArgumentNullException.ThrowIfNull(name);
        var n = name.Trim();
        if (n.StartsWith("CN=", StringComparison.OrdinalIgnoreCase))
        {
            var comma = n.IndexOf(',', StringComparison.Ordinal);
            n = comma < 0 ? n[3..] : n[3..comma];
        }
        return PrivilegedGroupNames.Contains(n, StringComparer.OrdinalIgnoreCase);
    }

    private static string? Code(Sid sid) =>
        sid.UnresolvedAlias ?? WellKnownSids.Find(sid)?.Code;

    private static bool IsDomainSid(Sid sid) =>
        sid.UnresolvedAlias is null && sid.Authority == 5 && sid.SubAuthorities.Count == 5 && sid.SubAuthorities[0] == 21;
}
