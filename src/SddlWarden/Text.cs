using System.Globalization;
using System.Text;

namespace SddlWarden.Cli;

internal static class Text
{
    /// <summary>
    /// A label or an input echoed back, made safe for a terminal: C0 and C1 controls, DEL, the
    /// bidirectional overrides and isolates (which can make a path read backwards), line and
    /// paragraph separators, unpaired surrogates and zero-width characters become \u{XXXX}.
    /// Backslashes are left alone, so Windows paths stay readable.
    /// </summary>
    public static string Escape(string s)
    {
        StringBuilder? sb = null;
        for (var i = 0; i < s.Length; i++)
        {
            var c = s[i];
            var unsafeChar = IsUnsafe(c)
                || (char.IsHighSurrogate(c) && (i + 1 >= s.Length || !char.IsLowSurrogate(s[i + 1])))
                || (char.IsLowSurrogate(c) && (i == 0 || !char.IsHighSurrogate(s[i - 1])));
            if (unsafeChar)
            {
                sb ??= new StringBuilder(s, 0, i, s.Length + 16);
                sb.Append(CultureInfo.InvariantCulture, $"\\u{{{(int)c:X4}}}");
            }
            else
            {
                sb?.Append(c);
            }
        }
        return sb?.ToString() ?? s;
    }

    /// <summary>A message that may quote the input, cut to a length that fits on a line.</summary>
    public static string Shorten(string s, int max = 200) => s.Length <= max ? s : s[..max] + "...";

    private static bool IsUnsafe(char c) =>
        c < 0x20 || c is >= '\u007F' and <= '\u009F'
        || c is '\u061C' or '\u200B' or '\u200C' or '\u200D' or '\u200E' or '\u200F' or '\u2028' or '\u2029' or '\uFEFF'
        || c is >= '\u202A' and <= '\u202E'
        || c is >= '\u2060' and <= '\u2069';
}
