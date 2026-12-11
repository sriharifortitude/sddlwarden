using System.Runtime.Versioning;
using SddlWarden.Testing;
using Xunit.Abstractions;
using static SddlWarden.Oracle.Oracle;

namespace SddlWarden.Oracle;

/// <summary>
/// sddlwarden's parser and writer against ConvertStringSecurityDescriptorToSecurityDescriptorW
/// and ConvertSecurityDescriptorToStringSecurityDescriptorW: for every input both must refuse it,
/// or both accept it and write the same canonical string. The only exceptions allowed are the
/// deliberate ones the README lists, and each is counted.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class ParseOracleTests(ITestOutputHelper output)
{
    private static readonly string[] UnsupportedAceTypes = ["(XA;", "(XD;", "(XU;", "(ZA;", "(RA;", "(SP;", "(TL;", "(FL;"];

    private sealed class Tally
    {
        internal long Compared, Identical, BothRefused, WindowsCannotPrint, Conditional, SecondAclAfterNull;
        internal readonly List<string> Disagreements = [];
    }

    private static void Compare(string input, Tally t)
    {
        t.Compared++;
        var windows = Native.Canonicalize(input);
        var ours = Ours(input, out var error);
        if (windows.Canonical is null)
        {
            if (ours is null && windows.PrintError != 0)
            {
                t.WindowsCannotPrint++;
            }
            else if (ours is null)
            {
                t.BothRefused++;
            }
            else if (t.Disagreements.Count < 20)
            {
                t.Disagreements.Add($"Windows refused (error {windows.ParseError}/{windows.PrintError}), sddlwarden accepted: [{Printable(input)}] -> [{ours}]");
            }
            return;
        }
        if (ours == windows.Canonical)
        {
            t.Identical++;
            return;
        }
        if (ours is null && UnsupportedAceTypes.Any(windows.Canonical.Contains))
        {
            t.Conditional++;
            return;
        }
        if (ours is null && error.Contains("appears twice", StringComparison.Ordinal)
            && input.Contains("NO_ACCESS_CONTROL", StringComparison.OrdinalIgnoreCase))
        {
            t.SecondAclAfterNull++;
            return;
        }
        if (t.Disagreements.Count < 20)
        {
            t.Disagreements.Add($"[{Printable(input)}]\n   Windows:     [{Printable(windows.Canonical)}]\n   sddlwarden:  {(ours is null ? "refused: " + error : "[" + ours + "]")}");
        }
    }

    private void Conclude(string what, Tally t)
    {
        Report(output, $"{what}: {N(t.Compared)} strings compared with Windows; {N(t.Identical)} accepted by both with "
            + $"identical canonical form, {N(t.BothRefused + t.WindowsCannotPrint)} refused by both "
            + $"({N(t.WindowsCannotPrint)} of them accepted by Windows into a descriptor it cannot print); deliberate "
            + $"differences: {N(t.Conditional)} conditional or resource-attribute ACEs, {N(t.SecondAclAfterNull)} second D:/S: "
            + $"after NO_ACCESS_CONTROL; disagreements: {t.Disagreements.Count}");
        Assert.True(t.Disagreements.Count == 0, string.Join("\n", t.Disagreements));
    }

    [WindowsFact]
    public void Descriptors_from_the_grammar_read_and_write_as_Windows_does()
    {
        var t = new Tally();
        for (var seed = 0; seed < 4; seed++)
        {
            var gen = new SddlGen(seed);
            for (var i = 0; i < 25_000; i++)
            {
                Compare(gen.Descriptor(), t);
            }
        }
        Conclude("grammatical descriptors", t);
    }

    [WindowsFact]
    public void Broken_descriptors_are_refused_or_accepted_as_Windows_does()
    {
        var t = new Tally();
        for (var seed = 100; seed < 110; seed++)
        {
            var gen = new SddlGen(seed);
            for (var i = 0; i < 50_000; i++)
            {
                Compare(gen.Mutant(), t);
            }
        }
        Conclude("mutated descriptors", t);
    }

    [WindowsFact]
    public void Every_UTF16_code_unit_in_the_places_the_parser_reads_numbers_and_separators()
    {
        string[] templates =
        [
            "D:(A;;{0};;;WD)", "D:(A;;{0}1;;;WD)", "D:(A;;0x{0};;;WD)", "D:(A;;1{0}2;;;WD)", "O:S-1-5-{0}",
            "O:S-1-5-1{0}", "O:S-1-{0}-1", "O:S-{0}-5-1", "D:(A;{0}OI;GA;;;WD)", "{0}D:(A;;GA;;;WD)",
            "D:{0}(A;;GA;;;WD)", "D:(A;;GA;;;WD{0})", "D:({0}A;;GA;;;WD)", "D:P{0}(A;;GA;;;WD)",
        ];
        var t = new Tally();
        for (var c = 1; c <= 0xFFFF; c++)
        {
            foreach (var template in templates)
            {
                Compare(template.Replace("{0}", ((char)c).ToString(), StringComparison.Ordinal), t);
            }
        }
        Conclude("every code unit in 14 positions", t);
    }

    [WindowsFact]
    public void The_deliberate_differences_are_these_and_Windows_still_behaves_this_way()
    {
        string[] acceptedByWindowsRefusedHere =
        [
            "D:(XA;;FA;;;WD;(Member_of {SID(BA)}))",
            "S:(RA;;;;;WD;(\"Project\",TS,0,\"x\"))",
            "S:(SP;;;;;S-1-17-1)",
            "D:NO_ACCESS_CONTROLO:BAD:(A;;GA;;;WD)",
        ];
        foreach (var s in acceptedByWindowsRefusedHere)
        {
            Assert.NotNull(Native.Canonicalize(s).Canonical);
            Assert.Null(Ours(s, out _));
        }
        string[] builtButUnprintable = ["O:S-2-5-1", "O:S-1-5-1-2-3-4-5-6-7-8-9-10-11-12-13-14-15-16"];
        foreach (var s in builtButUnprintable)
        {
            var w = Native.Canonicalize(s);
            Assert.True(w.Canonical is null && w.PrintError != 0, s);
            Assert.Null(Ours(s, out _));
        }
        Report(output, "deliberate differences: conditional, resource-attribute and scoped-policy ACEs and a second D: after NO_ACCESS_CONTROL are accepted by Windows and refused here; SIDs Windows cannot print are refused here");
    }

    [WindowsFact]
    public void Canonical_forms_round_trip_through_both()
    {
        long checkedForms = 0;
        var failures = new List<string>();
        var gen = new SddlGen(7);
        for (var i = 0; i < 10_000; i++)
        {
            var w = Native.Canonicalize(gen.Descriptor()).Canonical;
            if (w is null)
            {
                continue;
            }
            checkedForms++;
            var again = Native.Canonicalize(w).Canonical;
            var ours = Ours(w, out _);
            if (again != w || ours != w)
            {
                failures.Add($"[{w}] -> Windows [{again}], sddlwarden [{ours}]");
            }
        }
        Report(output, $"round trip: {N(checkedForms)} canonical forms read back unchanged by Windows and by sddlwarden; failures: {failures.Count}");
        Assert.True(failures.Count == 0, string.Join("\n", failures));
    }

    [WindowsFact]
    public void Every_two_letter_SID_alias_means_what_it_means_to_Windows()
    {
        var mismatches = new List<string>();
        int known = 0, domainOnly = 0, newer = 0;
        for (var a = 'A'; a <= 'Z'; a++)
        {
            for (var b = 'A'; b <= 'Z'; b++)
            {
                var code = $"{a}{b}";
                var windows = Native.SidBytes(code);
                var alias = WellKnownSids.Aliases.FirstOrDefault(x => x.Code == code);
                if (windows is null)
                {
                    if (alias?.Relative is WellKnownSids.RelativeTo.Domain or WellKnownSids.RelativeTo.RootDomain)
                    {
                        domainOnly++;
                    }
                    else if (alias is not null && RecentAliasesMissingHere.Contains(code))
                    {
                        newer++;
                    }
                    else if (alias is not null)
                    {
                        mismatches.Add($"{code}: Windows does not know it, sddlwarden has {alias.Name}");
                    }
                    continue;
                }
                known++;
                var resolved = alias is null ? null : ThisMachine.Resolve(alias);
                if (resolved?.ToString() != Native.SidString(windows))
                {
                    mismatches.Add($"{code}: Windows {Native.SidString(windows)}, sddlwarden {resolved?.ToString() ?? "unknown"}");
                }
            }
        }
        Report(output, $"aliases: all 676 two-letter codes tried; {known} known to this Windows and identical in sddlwarden; "
            + $"{domainOnly} domain-relative aliases refused by Windows outside a domain; "
            + $"{newer} newer than this Windows ({string.Join(", ", RecentAliasesMissingHere)}); mismatches: {mismatches.Count}");
        Assert.True(mismatches.Count == 0, string.Join("\n", mismatches));
    }
}
