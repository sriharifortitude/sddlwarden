using System.Globalization;
using System.Text;

namespace SddlWarden.Testing;

/// <summary>
/// Random SDDL: descriptors built from the grammar (with the spellings Windows accepts but
/// rarely sees: hex and decimal masks, lowercase, odd spacing, hex SID parts), and mutations of
/// them that break the grammar in the places the parser has to get exactly right.
/// </summary>
internal sealed class SddlGen(int seed)
{
    private readonly Random rng = new(seed);

    internal static readonly string[] MachineIndependentAliases =
    [
        "AA", "AC", "AG", "AN", "AO", "AS", "AU", "BA", "BG", "BO", "BU", "CD", "CG", "CO", "CY", "ED",
        "ER", "ES", "HA", "HI", "HO", "IS", "IU", "LS", "LU", "LW", "ME", "MP", "MS", "MU", "NO", "NS",
        "NU", "OW", "PO", "PS", "PU", "RA", "RC", "RD", "RE", "RM", "RU", "SH", "SI", "SO", "SS", "SU",
        "SY", "UD", "WD", "WR",
    ];

    internal static readonly string[] Guids =
    [
        "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2", "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2",
        "00299570-246d-11d0-a768-00aa006e0529", "bf9679c0-0de6-11d0-a285-00aa003049e2",
        "bf967aba-0de6-11d0-a285-00aa003049e2", "bf967a9c-0de6-11d0-a285-00aa003049e2",
        "4c164200-20c0-11d0-a768-00aa006e0529", "5b47d60f-6090-40b2-9f37-2a4de88f3063",
    ];

    private static readonly string[] Letters =
    [
        "CC", "DC", "LC", "SW", "RP", "WP", "DT", "LO", "CR", "SD", "RC", "WD", "WO", "GA", "GX", "GW", "GR",
        "FA", "FR", "FW", "FX", "KA", "KR", "KW", "KX",
    ];

    private static readonly uint[] InterestingMasks =
    [
        0x0, 0x1, 0x2, 0x100, 0x1FF, 0x10000, 0x20000, 0x40000, 0x80000, 0x100000, 0x1F01FF, 0x120089,
        0x120116, 0x1200A0, 0xF003F, 0x20019, 0x20006, 0xF01FF, 0x1301BF, 0x1200A9, 0x10000000,
        0x80000000, 0xF0000000, 0x2000000, 0x1000000, 0xFFFFFFFF,
    ];

    internal int Next(int max) => rng.Next(max);

    internal T Pick<T>(IReadOnlyList<T> items) => items[rng.Next(items.Count)];

    internal bool Chance(double p) => rng.NextDouble() < p;

    internal string Sid(bool labelOnly = false)
    {
        if (labelOnly)
        {
            return rng.Next(4) switch
            {
                0 => Pick(["LW", "ME", "MP", "HI", "SI"]),
                1 => "S-1-16-" + Pick(["4096", "8192", "8448", "12288", "16384", "0", "1234"]),
                2 => Pick(["lw", "hi"]),
                _ => "S-1-16-" + rng.Next(70000).ToString(CultureInfo.InvariantCulture),
            };
        }
        return rng.Next(10) switch
        {
            < 5 => Pick(MachineIndependentAliases),
            5 => Pick(MachineIndependentAliases).ToLowerInvariant(),
            6 => "S-1-5-21-" + string.Join('-', Enumerable.Range(0, 3).Select(_ => rng.Next().ToString(CultureInfo.InvariantCulture)))
                + "-" + Pick(["500", "512", "513", "519", "1105", "2001"]),
            7 => Pick(["S-1-5-32-544", "S-1-1-0", "S-1-5-11", "S-1-5-18", "S-1-3-4", "S-1-5-32-545"]),
            8 => Pick(["S-1-0x5-32-544", "S-1-5-0x20-544", "s-1-5-18", "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464", "S-1-15-2-2", "S-1-5-4294967295", "S-1-0x100000000-1"]),
            _ => "S-1-" + rng.Next(20).ToString(CultureInfo.InvariantCulture) + "-" + string.Join('-',
                Enumerable.Range(0, 1 + rng.Next(6)).Select(_ => rng.Next(4) == 0 ? "0x" + rng.Next(4096).ToString("x", CultureInfo.InvariantCulture) : rng.Next(100000).ToString(CultureInfo.InvariantCulture))),
        };
    }

    internal uint Mask() => rng.Next(3) switch
    {
        0 => Pick(InterestingMasks),
        1 => (uint)rng.NextInt64(0, 1L << 32),
        _ => Pick(InterestingMasks) | Pick(InterestingMasks),
    };

    internal string Rights(bool label)
    {
        if (label)
        {
            return rng.Next(3) switch
            {
                0 => string.Concat(Enumerable.Range(0, rng.Next(4)).Select(_ => Pick(["NW", "NR", "NX"]))),
                1 => "0x" + rng.Next(8).ToString("x", CultureInfo.InvariantCulture),
                _ => Pick(["NW", "NWNR", "nw", ""]),
            };
        }
        return rng.Next(6) switch
        {
            0 => "0x" + Mask().ToString(Chance(0.5) ? "x" : "X", CultureInfo.InvariantCulture),
            1 => Mask().ToString(CultureInfo.InvariantCulture),
            2 => string.Concat(Enumerable.Range(0, 1 + rng.Next(5)).Select(_ => Pick(Letters))),
            3 => string.Concat(Enumerable.Range(0, 1 + rng.Next(3)).Select(_ => Pick(Letters))).ToLowerInvariant(),
            4 => Pick(Letters) + "0x" + rng.Next(512).ToString("x", CultureInfo.InvariantCulture),
            _ => Pick(["FA", "GA", "GR", "GW", "GX", "RPWPCRCCDCLCLORCWOWDSDDTSW", "CCLCSWRPWPDTLOCRRC", "KA", "KR", "0x1200a9", "0x1301bf"]),
        };
    }

    internal string Flags(string type)
    {
        string[] pool = type switch
        {
            "AU" or "OU" => ["OI", "CI", "NP", "IO", "ID", "SA", "FA"],
            "A" => ["OI", "CI", "NP", "IO", "ID", "CR"],
            _ => ["OI", "CI", "NP", "IO", "ID"],
        };
        var n = rng.Next(4);
        return string.Concat(Enumerable.Range(0, n).Select(_ => Pick(pool)));
    }

    internal string Ace(bool dacl)
    {
        var type = dacl ? Pick(["A", "A", "D", "OA", "OD"]) : Pick(["AU", "OU", "ML"]);
        var label = type == "ML";
        var obj = type.StartsWith('O');
        var g1 = obj && Chance(0.7) ? Pick(Guids) : "";
        var g2 = obj && Chance(0.4) ? Pick(Guids) : "";
        if (Chance(0.2))
        {
            g1 = g1.ToUpperInvariant();
        }
        return $"({(Chance(0.1) ? type.ToLowerInvariant() : type)};{Flags(type)};{Rights(label)};{g1};{g2};{Sid(label)})";
    }

    internal string Acl(bool dacl)
    {
        var sb = new StringBuilder();
        if (Chance(0.3))
        {
            sb.Append('P');
        }
        if (Chance(0.2))
        {
            sb.Append("AR");
        }
        if (Chance(0.3))
        {
            sb.Append("AI");
        }
        if (Chance(0.05))
        {
            return sb.Append("NO_ACCESS_CONTROL").ToString();
        }
        var n = rng.Next(7);
        for (var i = 0; i < n; i++)
        {
            if (Chance(0.05))
            {
                sb.Append(' ');
            }
            sb.Append(Ace(dacl));
        }
        return sb.ToString();
    }

    /// <summary>A descriptor from the grammar, with its components in random order.</summary>
    internal string Descriptor()
    {
        var parts = new List<string>();
        if (Chance(0.8))
        {
            parts.Add("O:" + Sid());
        }
        if (Chance(0.6))
        {
            parts.Add("G:" + Sid());
        }
        if (Chance(0.95))
        {
            parts.Add("D:" + Acl(true));
        }
        if (Chance(0.3))
        {
            parts.Add("S:" + Acl(false));
        }
        if (Chance(0.3))
        {
            parts = [.. parts.OrderBy(_ => rng.Next())];
        }
        return string.Join(Chance(0.05) ? " " : "", parts);
    }

    private static readonly string[] Inserts =
    [
        "(", ")", ";", ":", "-", " ", "  ", "0", "1", "9", "x", "0x", "A", "D", "O", "S", "G", "P", "AI",
        "OA", "WD", "BA", "S-1-", "GA", "FA", ";;", ")(", "\t", "\u00A0", "\u3000", "\uFF11", "\u0661",
        "a", "z", "NO_ACCESS_CONTROL", "OI", "CI", "IO", "ID", "SA", "CR", "+", "-1", "{", "}", "ML", "AU",
        "NW", "XA", "\u0131", "\u017F", "e", "f", "F",
    ];

    /// <summary>A grammatical descriptor, broken in one to four places.</summary>
    internal string Mutant()
    {
        var s = Descriptor();
        var n = 1 + rng.Next(4);
        for (var i = 0; i < n; i++)
        {
            s = Mutate(s);
        }
        return s;
    }

    private string Mutate(string s)
    {
        var p = s.Length == 0 ? 0 : rng.Next(s.Length + 1);
        switch (rng.Next(7))
        {
            case 0 when s.Length > 0:
                return s.Remove(Math.Min(p, s.Length - 1), 1);
            case 1:
                return s.Insert(p, Pick(Inserts));
            case 2 when s.Length > 1:
                {
                    var a = rng.Next(s.Length);
                    var len = rng.Next(Math.Min(12, s.Length - a)) + 1;
                    return s.Insert(p, s.Substring(a, len));
                }
            case 3 when s.Length > 0:
                return s[..p];
            case 4 when s.Length > 0:
                {
                    var q = Math.Min(p, s.Length - 1);
                    return s.Remove(q, 1).Insert(q, Pick(Inserts));
                }
            case 5:
                {
                    var other = Descriptor();
                    var cut = other.Length == 0 ? 0 : rng.Next(other.Length);
                    return s[..p] + other[cut..];
                }
            default:
                return s.Length > 0 ? s.Remove(Math.Min(p, s.Length - 1), Math.Min(1 + rng.Next(6), s.Length - Math.Min(p, s.Length - 1))) : s;
        }
    }
}
