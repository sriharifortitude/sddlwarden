using System.Globalization;
using System.Text;

namespace SddlWarden.Sddl;

/// <summary>
/// The two-letter access rights of SDDL, and the way Windows writes a mask back: one of the
/// file or registry composites if the mask is exactly that, otherwise single letters in a fixed
/// order if every bit has one, otherwise hex.
/// </summary>
internal static class RightsText
{
    private static readonly (string Code, uint Mask)[] Composites =
    [
        ("FA", 0x1F01FF), ("FR", 0x120089), ("FW", 0x120116), ("FX", 0x1200A0),
        ("KA", 0xF003F), ("KR", 0x20019), ("KW", 0x20006), ("KX", 0x20019),
    ];

    private static readonly (string Code, uint Mask)[] Singles =
    [
        ("CC", 0x1), ("DC", 0x2), ("LC", 0x4), ("SW", 0x8), ("RP", 0x10), ("WP", 0x20),
        ("DT", 0x40), ("LO", 0x80), ("CR", 0x100), ("SD", 0x10000), ("RC", 0x20000),
        ("WD", 0x40000), ("WO", 0x80000), ("GA", 0x10000000), ("GX", 0x20000000),
        ("GW", 0x40000000), ("GR", 0x80000000),
    ];

    private static readonly (string Code, uint Mask)[] Label = [("NW", 0x1), ("NR", 0x2), ("NX", 0x4)];

    private static readonly uint SinglesMask = Singles.Aggregate(0u, (m, s) => m | s.Mask);

    internal static uint? Lookup(char a, char b, bool label)
    {
        var table = label ? Label : Singles.Concat(Composites);
        foreach (var (code, mask) in table)
        {
            if (char.ToUpperInvariant(a) == code[0] && char.ToUpperInvariant(b) == code[1] && a < 128 && b < 128)
            {
                return mask;
            }
        }
        return null;
    }

    internal static string Format(uint mask, bool label)
    {
        if (mask == 0)
        {
            return "";
        }
        if (label)
        {
            return Join(Label, mask);
        }
        foreach (var (code, m) in Composites)
        {
            if (m == mask)
            {
                return code;
            }
        }
        if ((mask & ~SinglesMask) != 0)
        {
            return "0x" + mask.ToString("x", CultureInfo.InvariantCulture);
        }
        return Join(Singles, mask);
    }

    private static string Join((string Code, uint Mask)[] table, uint mask)
    {
        var sb = new StringBuilder();
        foreach (var (code, m) in table)
        {
            if ((mask & m) != 0)
            {
                sb.Append(code);
            }
        }
        return sb.ToString();
    }
}
