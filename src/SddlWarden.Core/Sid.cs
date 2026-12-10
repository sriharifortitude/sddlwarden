using System.Globalization;
using System.Text;
using SddlWarden.Sddl;

namespace SddlWarden;

/// <summary>
/// A security identifier. Either concrete (authority and subauthorities), or one of the SDDL
/// aliases relative to a domain or machine that was not given, such as DA, which stays symbolic:
/// it equals only itself.
/// </summary>
public sealed class Sid : IEquatable<Sid>
{
    public const int MaxSubAuthorities = 15;
    public const ulong MaxAuthority = 0xFFFF_FFFF_FFFF;

    private readonly uint[] subAuthorities;

    public Sid(ulong authority, params uint[] subAuthorities)
    {
        ArgumentNullException.ThrowIfNull(subAuthorities);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(authority, MaxAuthority);
        if (subAuthorities.Length is 0 or > MaxSubAuthorities)
        {
            throw new ArgumentOutOfRangeException(nameof(subAuthorities));
        }
        Authority = authority;
        this.subAuthorities = (uint[])subAuthorities.Clone();
    }

    private Sid(string unresolvedAlias)
    {
        UnresolvedAlias = unresolvedAlias;
        subAuthorities = [];
    }

    public ulong Authority { get; }

    public IReadOnlyList<uint> SubAuthorities => subAuthorities;

    /// <summary>The SDDL alias, for a domain- or machine-relative alias whose domain is unknown.</summary>
    public string? UnresolvedAlias { get; }

    /// <summary>Size of the binary SID; an unresolved alias is sized as a domain SID with a RID.</summary>
    public int BinaryLength => 8 + 4 * (UnresolvedAlias is null ? subAuthorities.Length : 5);

    internal static Sid Unresolved(string alias) => new(alias);

    public static Sid Parse(string text) => SidText.ParseStrict(text);

    /// <summary>A SID with one more subauthority, such as a domain SID and a RID.</summary>
    public Sid Append(uint rid)
    {
        if (UnresolvedAlias is not null)
        {
            throw new InvalidOperationException("an unresolved alias has no subauthorities");
        }
        return new Sid(Authority, [.. subAuthorities, rid]);
    }

    public bool StartsWith(Sid prefix)
    {
        ArgumentNullException.ThrowIfNull(prefix);
        if (UnresolvedAlias is not null || prefix.UnresolvedAlias is not null)
        {
            return false;
        }
        return Authority == prefix.Authority
            && prefix.subAuthorities.Length <= subAuthorities.Length
            && subAuthorities.AsSpan(0, prefix.subAuthorities.Length).SequenceEqual(prefix.subAuthorities);
    }

    /// <summary>The S-1-... form, with the authority in hex from 2^32 up, as Windows writes it.</summary>
    public override string ToString()
    {
        if (UnresolvedAlias is not null)
        {
            return UnresolvedAlias;
        }
        var sb = new StringBuilder("S-1-");
        sb.Append(Authority < 0x1_0000_0000
            ? Authority.ToString(CultureInfo.InvariantCulture)
            : "0x" + Authority.ToString("X", CultureInfo.InvariantCulture));
        foreach (var s in subAuthorities)
        {
            sb.Append('-').Append(s.ToString(CultureInfo.InvariantCulture));
        }
        return sb.ToString();
    }

    public bool Equals(Sid? other) =>
        other is not null
        && UnresolvedAlias == other.UnresolvedAlias
        && Authority == other.Authority
        && subAuthorities.AsSpan().SequenceEqual(other.subAuthorities);

    public override bool Equals(object? obj) => obj is Sid s && Equals(s);

    public override int GetHashCode()
    {
        var h = new HashCode();
        h.Add(UnresolvedAlias);
        h.Add(Authority);
        foreach (var s in subAuthorities)
        {
            h.Add(s);
        }
        return h.ToHashCode();
    }

    public static bool operator ==(Sid? a, Sid? b) => a is null ? b is null : a.Equals(b);

    public static bool operator !=(Sid? a, Sid? b) => !(a == b);
}
