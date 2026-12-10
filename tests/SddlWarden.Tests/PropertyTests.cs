using System.Globalization;
using SddlWarden.Access;
using SddlWarden.Analysis;
using SddlWarden.Sddl;
using SddlWarden.Testing;
using Xunit.Abstractions;

namespace SddlWarden.Tests;

/// <summary>
/// Properties checked on generated input, on every platform. The counts are printed (run with
/// --logger "console;verbosity=detailed") and quoted in the README.
/// </summary>
public class PropertyTests(ITestOutputHelper output)
{
    private static string N(long n) => n.ToString("N0", CultureInfo.InvariantCulture);

    [Fact]
    public void Parsing_fails_only_with_a_parse_error_and_canonical_form_is_a_fixed_point()
    {
        long parsed = 0, refused = 0;
        var failures = new List<string>();
        for (var seed = 0; seed < 4; seed++)
        {
            var gen = new SddlGen(1000 + seed);
            var rng = new Random(2000 + seed);
            for (var i = 0; i < 25_000; i++)
            {
                var input = (i % 3) switch
                {
                    0 => gen.Descriptor(),
                    1 => gen.Mutant(),
                    _ => new string(Enumerable.Range(0, rng.Next(40)).Select(_ => (char)rng.Next(0x20, 0x7F)).ToArray()),
                };
                try
                {
                    var once = SddlWriter.Write(SddlParser.Parse(input));
                    var twice = SddlWriter.Write(SddlParser.Parse(once));
                    parsed++;
                    if (once != twice)
                    {
                        failures.Add($"{input} -> {once} -> {twice}");
                    }
                }
                catch (SddlParseException)
                {
                    refused++;
                }
#pragma warning disable CA1031 // the property is that nothing else escapes
                catch (Exception e)
#pragma warning restore CA1031
                {
                    failures.Add($"{input}: {e.GetType().Name} {e.Message}");
                }
            }
        }
        output.WriteLine($"parser: {N(parsed + refused)} inputs, {N(parsed)} parsed and stable, {N(refused)} refused with a parse error, {failures.Count} failures");
        Assert.True(failures.Count == 0, string.Join("\n", failures.Take(20)));
    }

    /// <summary>
    /// Each finding that says an ACE changes nothing, or that the order changes nothing, is
    /// checked by removing the ACE (or putting the DACL in canonical order) and comparing access
    /// for 24 tokens. A token holds the groups its SIDs imply, as Windows tokens do; privileged
    /// groups may be deny-only, as UAC leaves them.
    /// </summary>
    [Fact]
    public void Findings_that_say_nothing_changes_are_true_for_every_token_tried()
    {
        long descriptors = 0, claims = 0, checks = 0;
        var byRule = new Dictionary<string, long>();
        var failures = new List<string>();
        for (var seed = 0; seed < 4; seed++)
        {
            var gen = new AccessGen(3000 + seed);
            for (var i = 0; i < 3_000; i++)
            {
                var objectAces = i % 2 == 1;
                var text = gen.Descriptor(objectAces);
                var sd = SddlParser.Parse(text);
                var kind = objectAces ? ObjectKind.DirectoryObject : ObjectKind.Service;
                var report = Analyzer.Analyze(sd, new Target(kind));
                descriptors++;
                var assigned = Assignment.Apply(sd, kind);
                var types = objectAces ? gen.ObjectTypes().Select(t => new ObjectTypeNode(t.Level, t.Type)).ToList() : [];
                var tokens = Enumerable.Range(0, 24).Select(_ => Token(gen)).ToList();
                foreach (var f in report.Findings)
                {
                    SecurityDescriptor changed;
                    if (f.Rule == Rules.GrantsNothing || f.Rule == Rules.IneffectiveDeny)
                    {
                        var aces = assigned.Dacl!.Aces.Where((_, k) => k != f.AceIndex - 1).ToList();
                        changed = assigned with { Dacl = assigned.Dacl with { Aces = aces } };
                    }
                    else if (f.Rule == Rules.NonCanonical && f.Message.Contains(Analyzer.NoEffectPhrase, StringComparison.Ordinal))
                    {
                        var aces = assigned.Dacl!.Aces.Select((a, k) => (a, k))
                            .OrderBy(t => t.a.IsInherited ? 2 : t.a.IsDeny ? 0 : 1).ThenBy(t => t.k).Select(t => t.a).ToList();
                        changed = assigned with { Dacl = assigned.Dacl with { Aces = aces } };
                    }
                    else
                    {
                        continue;
                    }
                    claims++;
                    byRule[f.Rule.Id] = byRule.GetValueOrDefault(f.Rule.Id) + 1;
                    foreach (var token in tokens)
                    {
                        checks++;
                        var before = AccessCheck.MaximumAllowed(assigned, token, types);
                        var after = AccessCheck.MaximumAllowed(changed, token, types);
                        if (!before.SequenceEqual(after))
                        {
                            failures.Add($"{f.Rule.Id} {f.Message} | {text} | token {string.Join(",", token.Enabled)} deny-only {string.Join(",", token.DenyOnly)}");
                            break;
                        }
                    }
                }
            }
        }
        output.WriteLine($"analyzer: {N(descriptors)} descriptors, {N(claims)} no-effect claims ({string.Join(", ", byRule.OrderBy(k => k.Key).Select(k => $"{k.Key} {N(k.Value)}"))}), {N(checks)} access checks, {failures.Count} failures");
        Assert.True(failures.Count == 0, string.Join("\n", failures.Take(20)));
    }

    private static AccessToken Token(AccessGen gen)
    {
        var (enabled, denyOnly) = gen.Token();
        var sids = enabled.Select(s => SddlParser.Parse("O:" + s).Owner!).SelectMany(Principals.TokenFor).ToHashSet();
        var deny = denyOnly.Select(s => SddlParser.Parse("O:" + s).Owner!)
            .Where(s => Principals.Classify(s) == PrincipalClass.Privileged && !sids.Contains(s)).ToHashSet();
        sids.UnionWith(deny.SelectMany(Principals.TokenFor).Where(s => !deny.Contains(s)));
        return new AccessToken(sids, deny);
    }

    [Fact]
    public void The_analyzer_handles_any_descriptor_the_parser_accepts()
    {
        long analysed = 0;
        foreach (var kind in Enum.GetValues<ObjectKind>())
        {
            var gen = new SddlGen(4000 + (int)kind);
            for (var i = 0; i < 4_000; i++)
            {
                SecurityDescriptor sd;
                try
                {
                    sd = SddlParser.Parse(gen.Descriptor());
                }
                catch (SddlParseException)
                {
                    continue;
                }
                var report = Analyzer.Analyze(sd, new Target(kind));
                Assert.All(report.Findings, f => Assert.False(string.IsNullOrEmpty(f.Message)));
                analysed++;
            }
        }
        output.WriteLine($"analyzer: {N(analysed)} generated descriptors across {Enum.GetValues<ObjectKind>().Length} object types analysed without an exception");
    }
}
