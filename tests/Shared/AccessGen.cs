using System.Globalization;
using System.Text;

namespace SddlWarden.Testing;

/// <summary>
/// Descriptors and tokens drawn from small pools, so that allows, denies, owners and object
/// types collide often: the cases an access check can get wrong.
/// </summary>
internal sealed class AccessGen(int seed, string[]? pool = null)
{
    private readonly Random rng = new(seed);
    private readonly string[] sids = pool ?? SidPool;

    internal static readonly string[] SidPool =
    [
        "WD", "AU", "BA", "BU", "SY", "OW", "PS", "CO", "AN",
        "S-1-5-21-1000-2000-3000-1105", "S-1-5-21-1000-2000-3000-1106", "S-1-5-21-1000-2000-3000-513",
    ];

    internal static readonly string[] GuidPool =
    [
        "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2", "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2",
        "00299570-246d-11d0-a768-00aa006e0529", "bf9679c0-0de6-11d0-a285-00aa003049e2",
        "bf967aba-0de6-11d0-a285-00aa003049e2", "4c164200-20c0-11d0-a768-00aa006e0529",
    ];

    private static readonly uint[] Bits = [0x1, 0x2, 0x4, 0x10, 0x20, 0x100, 0x10000, 0x20000, 0x40000, 0x80000, 0x100000];

    private T Pick<T>(IReadOnlyList<T> items) => items[rng.Next(items.Count)];

    private uint Mask()
    {
        if (rng.Next(8) == 0)
        {
            return rng.Next(3) switch { 0 => 0x1F01FF, 1 => 0xF01FF, _ => 0x10000000 | Pick(Bits) };
        }
        uint m = 0;
        var k = 1 + rng.Next(4);
        for (var i = 0; i < k; i++)
        {
            m |= Pick(Bits);
        }
        return m;
    }

    internal string Descriptor(bool objectAces)
    {
        var sb = new StringBuilder("O:").Append(Pick(sids.Where(s => s is not ("OW" or "PS" or "CO")).ToList())).Append("G:BA");
        if (rng.Next(20) == 0)
        {
            return sb.Append(rng.Next(2) == 0 ? "D:NO_ACCESS_CONTROL" : "").ToString();
        }
        sb.Append("D:");
        var n = rng.Next(9);
        for (var i = 0; i < n; i++)
        {
            var type = objectAces ? Pick(["A", "D", "OA", "OD"]) : Pick(["A", "A", "D"]);
            var flags = rng.Next(6) == 0 ? Pick(["IO", "OICIIO", "ID", "CI", "OICI"]) : "";
            string g1 = "", g2 = "";
            if (type.StartsWith('O'))
            {
                g1 = rng.Next(4) == 0 ? "" : Pick(GuidPool);
                g2 = g1.Length == 0 || rng.Next(3) == 0 ? Pick(GuidPool) : "";
            }
            sb.Append(CultureInfo.InvariantCulture, $"({type};{flags};0x{Mask():x};{g1};{g2};{Pick(sids)})");
        }
        return sb.ToString();
    }

    /// <summary>A token: some SIDs from the pool, a few deny-only, at least one enabled.</summary>
    internal (List<string> Enabled, List<string> DenyOnly) Token()
    {
        var enabled = new List<string>();
        var denyOnly = new List<string>();
        foreach (var s in sids)
        {
            if (s is "OW" or "PS" or "CO")
            {
                continue;
            }
            var r = rng.Next(10);
            if (r < 4)
            {
                enabled.Add(s);
            }
            else if (r == 4)
            {
                denyOnly.Add(s);
            }
        }
        if (enabled.Count == 0)
        {
            enabled.Add(sids.First(s => s is not ("OW" or "PS" or "CO")));
        }
        return (enabled, denyOnly);
    }

    /// <summary>An object type list: one root at level 0, then GUIDs from the pool at levels 1 to 3.</summary>
    internal List<(ushort Level, Guid Type)> ObjectTypes()
    {
        var guids = GuidPool.OrderBy(_ => rng.Next()).Select(Guid.Parse).ToList();
        var list = new List<(ushort, Guid)> { (0, guids[0]) };
        var n = rng.Next(guids.Count);
        ushort level = 0;
        for (var i = 1; i <= n; i++)
        {
            level = (ushort)Math.Max(1, Math.Min(level + 1, rng.Next(1, 4)));
            list.Add((level, guids[i]));
        }
        return list;
    }
}
