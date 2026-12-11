namespace SddlWarden;

/// <summary>
/// What SDDL's domain- and machine-relative aliases (DA, EA, LA and the rest) stand for. Windows
/// fills these in from the machine it runs on; sddlwarden reads descriptors exported elsewhere,
/// so it is told, and otherwise keeps the alias symbolic.
/// </summary>
public sealed record SddlOptions
{
    public static SddlOptions Default { get; } = new();

    public Sid? DomainSid { get; init; }

    /// <summary>The forest root domain, for EA, SA, EK and RO; the domain itself when not given.</summary>
    public Sid? RootDomainSid { get; init; }

    public Sid? MachineSid { get; init; }

    /// <summary>Refuse a relative alias that cannot be resolved, as Windows does outside a domain.</summary>
    public bool RejectUnresolvedAliases { get; init; }

    /// <summary>
    /// Aliases to read as unknown, as a Windows build older than the alias does. Only the oracle
    /// tests set this, to compare against whichever Windows they run on.
    /// </summary>
    internal IReadOnlySet<string> AliasesUnknown { get; init; } = new HashSet<string>();

    private Sid? BaseFor(WellKnownSids.RelativeTo relative) => relative switch
    {
        WellKnownSids.RelativeTo.Domain => DomainSid,
        WellKnownSids.RelativeTo.RootDomain => RootDomainSid ?? DomainSid,
        WellKnownSids.RelativeTo.Machine => MachineSid,
        _ => null,
    };

    /// <summary>The SID an alias stands for, an unresolved placeholder, or null when it must be refused.</summary>
    internal Sid? Resolve(WellKnownSids.SidAlias alias)
    {
        if (alias.Sid is not null)
        {
            return alias.Sid;
        }
        var b = BaseFor(alias.Relative);
        if (b is not null)
        {
            return b.Append(alias.Rid);
        }
        return RejectUnresolvedAliases ? null : Sid.Unresolved(alias.Code);
    }

    internal WellKnownSids.SidAlias? RelativeAliasFor(Sid sid)
    {
        if (sid.UnresolvedAlias is not null || sid.SubAuthorities.Count == 0)
        {
            return null;
        }
        foreach (var a in WellKnownSids.Aliases)
        {
            if (a.Sid is null && BaseFor(a.Relative) is { } b
                && sid.SubAuthorities.Count == b.SubAuthorities.Count + 1
                && sid.StartsWith(b) && sid.SubAuthorities[^1] == a.Rid)
            {
                return a;
            }
        }
        return null;
    }
}
