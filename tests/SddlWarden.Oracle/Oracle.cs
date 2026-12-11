using System.Globalization;
using System.Runtime.Versioning;
using SddlWarden.Sddl;
using Xunit.Abstractions;

namespace SddlWarden.Oracle;

/// <summary>A test that asks Windows for the answer, and so runs only on Windows.</summary>
public sealed class WindowsFactAttribute : FactAttribute
{
    public WindowsFactAttribute()
    {
        if (!OperatingSystem.IsWindows())
        {
            Skip = "the oracle is Windows itself (advapi32, authz.dll, ntdll); there is nothing to compare with on "
                + System.Runtime.InteropServices.RuntimeInformation.OSDescription;
        }
    }
}

[SupportedOSPlatform("windows")]
internal static class Oracle
{
    /// <summary>
    /// Aliases that recent Windows builds added and older ones refuse. Build 26300 knows AG;
    /// the windows-latest runner does not. An alias missing here that this Windows lacks is a
    /// mismatch, so the list cannot hide a wrong entry in the alias table.
    /// </summary>
    internal static readonly IReadOnlySet<string> RecentAliases = new HashSet<string> { "AG" };

    /// <summary>The recent aliases this Windows does not know yet.</summary>
    internal static readonly IReadOnlySet<string> RecentAliasesMissingHere =
        RecentAliases.Where(code => Native.SidBytes(code) is null).ToHashSet();

    /// <summary>
    /// The options under which sddlwarden should read SDDL exactly as this machine does: LA and LG
    /// resolve against its account domain, the domain aliases fail, as they do outside a domain,
    /// and aliases newer than this Windows are unknown.
    /// </summary>
    internal static readonly SddlOptions ThisMachine = MachineOptions();

    private static SddlOptions MachineOptions()
    {
        var la = Native.SidString(Native.SidBytes("LA")!);
        return new SddlOptions
        {
            MachineSid = Sid.Parse(la[..la.LastIndexOf('-')]),
            RejectUnresolvedAliases = true,
            AliasesUnknown = RecentAliasesMissingHere,
        };
    }

    internal static string? Ours(string sddl, out string error)
    {
        error = "";
        try
        {
            return SddlWriter.Write(SddlParser.Parse(sddl, ThisMachine), ThisMachine);
        }
        catch (SddlParseException e)
        {
            error = e.Message;
            return null;
        }
    }

    internal static Sid SidOf(string text) => SddlParser.Parse("O:" + text).Owner!;

    /// <summary>Writes a result line to the test output and, in GitHub Actions, to the job summary.</summary>
    internal static void Report(ITestOutputHelper output, string line)
    {
        output.WriteLine(line);
        var summary = Environment.GetEnvironmentVariable("GITHUB_STEP_SUMMARY");
        if (!string.IsNullOrEmpty(summary))
        {
            File.AppendAllText(summary, "- " + line + Environment.NewLine);
        }
    }

    internal static string N(long n) => n.ToString("N0", CultureInfo.InvariantCulture);

    internal static string Printable(string s) =>
        string.Concat(s.Select(c => c is < ' ' or > '~' ? $"\\u{(int)c:X4}" : c.ToString()));
}
