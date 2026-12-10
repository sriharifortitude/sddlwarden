namespace SddlWarden.Sddl;

/// <summary>
/// The number parsing advapi32 does through msvcrt's wcstoul and _wcstoui64, reproduced
/// character for character, because SDDL inherits all of it: leading Unicode whitespace, a sign,
/// octal after a leading zero, digits from seventeen scripts, and an overflow that saturates
/// before the sign is applied. The character sets were taken from Windows by trying every
/// UTF-16 code unit (see the oracle tests).
/// </summary>
internal static class CrtNumbers
{
    private static readonly char[] DigitZeros =
    [
        '0', '\u0660', '\u06F0', '\u0966', '\u09E6', '\u0A66', '\u0AE6', '\u0B66', '\u0C66',
        '\u0CE6', '\u0D66', '\u0E50', '\u0ED0', '\u0F20', '\u1040', '\u17E0', '\u1810', '\uFF10',
    ];

    internal static bool IsSpace(char c) => c switch
    {
        '\t' or '\n' or '\v' or '\f' or '\r' or ' ' => true,
        '\u00A0' or '\u1680' or '\u180E' or '\u2028' or '\u2029' or '\u202F' or '\u205F' or '\u3000' => true,
        >= '\u2000' and <= '\u200A' => true,
        _ => false,
    };

    /// <summary>msvcrt's _wchartodigit: the value of a decimal digit in any of the scripts it knows, or -1.</summary>
    internal static int DigitValue(char c)
    {
        foreach (var zero in DigitZeros)
        {
            if (c >= zero && c <= zero + 9)
            {
                return c - zero;
            }
        }
        return -1;
    }

    private static int DigitInBase(char c, int numberBase)
    {
        var d = DigitValue(c);
        if (d < 0)
        {
            if (c is >= 'a' and <= 'z')
            {
                d = c - 'a' + 10;
            }
            else if (c is >= 'A' and <= 'Z')
            {
                d = c - 'A' + 10;
            }
            else
            {
                return -1;
            }
        }
        return d < numberBase ? d : -1;
    }

    /// <summary>
    /// wcstoul or _wcstoui64 starting at <paramref name="pos"/>. Returns false, leaving
    /// <paramref name="pos"/> alone, when no digit was read; otherwise moves it past the number.
    /// </summary>
    internal static bool Parse(string s, ref int pos, int numberBase, bool sixtyFourBit, out ulong value)
    {
        value = 0;
        var max = sixtyFourBit ? ulong.MaxValue : uint.MaxValue;
        var p = pos;
        while (p < s.Length && IsSpace(s[p]))
        {
            p++;
        }
        var negative = false;
        if (p < s.Length && (s[p] == '-' || s[p] == '+'))
        {
            negative = s[p] == '-';
            p++;
        }
        var c = p < s.Length ? s[p] : '\0';
        var next = p + 1 < s.Length ? s[p + 1] : '\0';
        if (numberBase == 0)
        {
            numberBase = DigitValue(c) != 0 ? 10 : (next is 'x' or 'X') ? 16 : 8;
        }
        if (numberBase == 16 && DigitValue(c) == 0 && next is 'x' or 'X')
        {
            p += 2;
        }
        var readDigit = false;
        var overflow = false;
        ulong number = 0;
        while (p < s.Length)
        {
            var d = DigitInBase(s[p], numberBase);
            if (d < 0)
            {
                break;
            }
            readDigit = true;
            var limit = max / (ulong)numberBase;
            if (number < limit || (number == limit && (ulong)d <= max % (ulong)numberBase))
            {
                number = number * (ulong)numberBase + (ulong)d;
            }
            else
            {
                overflow = true;
            }
            p++;
        }
        if (!readDigit)
        {
            return false;
        }
        if (overflow)
        {
            number = max;
        }
        if (negative)
        {
            number = (0 - number) & max;
        }
        value = number;
        pos = p;
        return true;
    }
}
