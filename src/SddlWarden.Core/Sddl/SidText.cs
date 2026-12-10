namespace SddlWarden.Sddl;

/// <summary>
/// The literal S-1-... form as SDDL reads it. The revision and authority go through the CRT
/// (whitespace, a sign and Unicode digits are all accepted there); subauthorities take only ASCII
/// and fullwidth digits, saturate at 2^32-1 instead of failing, and are hex when they start with
/// 0x. A revision written in hex makes every number after it hex.
/// </summary>
internal static class SidText
{
    internal static Sid? ParseLiteral(string t, char following = '\0')
    {
        if (t.Length < 2 || (t[0] != 'S' && t[0] != 's') || t[1] != '-')
        {
            return null;
        }
        var p = 2;
        var hex = HasHexPrefix(t, p);
        if (MinusFirst(t, p) || !CrtNumbers.Parse(t, ref p, hex ? 16 : 10, false, out var revision) || revision != 1)
        {
            return null;
        }
        if (p >= t.Length || t[p] != '-')
        {
            return null;
        }
        p++;
        if (MinusFirst(t, p) || !CrtNumbers.Parse(t, ref p, hex || HasHexPrefix(t, p) ? 16 : 10, true, out var authority)
            || authority > Sid.MaxAuthority)
        {
            return null;
        }
        Span<uint> subs = stackalloc uint[Sid.MaxSubAuthorities];
        var count = 0;
        while (p < t.Length)
        {
            if (t[p] != '-' || count == Sid.MaxSubAuthorities)
            {
                return null;
            }
            p++;
            var subHex = hex;
            var prefixed = HasHexPrefix(t, p);
            if (prefixed)
            {
                subHex = true;
                p += 2;
            }
            var any = false;
            ulong value = 0;
            while (p < t.Length)
            {
                var d = SubAuthorityDigit(t[p], subHex);
                if (d < 0)
                {
                    break;
                }
                any = true;
                value = Math.Min(value * (subHex ? 16u : 10u) + (uint)d, uint.MaxValue);
                p++;
            }
            // Windows checks the first digit in the whole string but reads the value from the
            // token alone: an owner cut short just before "D:" ends in a subauthority of 0.
            if (!any && (prefixed || p < t.Length || !char.IsAsciiHexDigit(following)))
            {
                return null;
            }
            subs[count++] = (uint)value;
        }
        return count == 0 ? null : new Sid(authority, subs[..count].ToArray());
    }

    internal static Sid ParseStrict(string text) =>
        ParseLiteral(text) ?? throw new FormatException($"not a SID: {text}");

    // Windows splits the SID at each '-' before converting, so a number cannot carry a minus sign
    // (it would be a separator), although it can carry a plus sign and leading whitespace.
    private static bool MinusFirst(string t, int p)
    {
        while (p < t.Length && CrtNumbers.IsSpace(t[p]))
        {
            p++;
        }
        return p < t.Length && t[p] == '-';
    }

    private static bool HasHexPrefix(string t, int p) =>
        p + 1 < t.Length && t[p] == '0' && t[p + 1] is 'x' or 'X';

    private static int SubAuthorityDigit(char c, bool hex) => c switch
    {
        >= '0' and <= '9' => c - '0',
        >= '\uFF10' and <= '\uFF19' => c - '\uFF10',
        >= 'a' and <= 'f' when hex => c - 'a' + 10,
        >= 'A' and <= 'F' when hex => c - 'A' + 10,
        _ => -1,
    };
}
