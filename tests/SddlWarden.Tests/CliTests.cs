using System.Text.Json;
using SddlWarden.Cli;

namespace SddlWarden.Tests;

public class CliTests
{
    private static readonly string Root = FindRoot();

    private static string FindRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "SddlWarden.slnx")))
        {
            dir = dir.Parent;
        }
        return dir?.FullName ?? throw new InvalidOperationException("repository root not found");
    }

    private static string Data(string name) => Path.Combine(Root, "testdata", name);

    private static (int Code, string Out, string Err) Run(string stdin, params string[] args) => Run(new StringReader(stdin), args);

    private static (int Code, string Out, string Err) Run(TextReader stdin, params string[] args)
    {
        using var stdout = new StringWriter();
        using var stderr = new StringWriter();
        var code = Program.Run(args, stdin, stdout, stderr);
        return (code, stdout.ToString(), stderr.ToString());
    }

    [Theory]
    [InlineData(0, "O:BAD:(A;;FA;;;BA)(A;;FR;;;BU)")]
    [InlineData(1, "O:BAD:(A;;GA;;;WD)")]
    [InlineData(1, "O:BAD:(A;;GW;;;BU)")]
    [InlineData(0, "O:BAD:(A;;GW;;;BU)", "--fail-on", "critical")]
    [InlineData(1, "O:BAD:(A;;FR;;;WD)(A;;FR;;;BU)", "--fail-on", "low")]
    [InlineData(0, "O:BAD:NO_ACCESS_CONTROL", "--fail-on", "none")]
    [InlineData(2, "O:BAD:(A;;ZZ;;;WD)")]
    [InlineData(2, "O:BA", "--bogus")]
    [InlineData(2, "O:BA", "--format", "xml")]
    [InlineData(2, "O:BA", "--type", "printer")]
    [InlineData(2, "O:BA", "--as", "S-1-5-nope")]
    [InlineData(2, "O:BA", "--deny-only", "BA")]
    [InlineData(2, "O:BA", "--as", "DA")]
    public void Exit_status_follows_the_worst_finding_and_fail_on(int expected, string sddl, params string[] options)
    {
        Assert.Equal(expected, Run("", [.. options, sddl]).Code);
    }

    [Fact]
    public void No_input_is_a_usage_error()
    {
        var (code, _, err) = Run("");
        Assert.Equal(2, code);
        Assert.Contains("no descriptors", err, StringComparison.Ordinal);
    }

    [Fact]
    public void A_bad_descriptor_does_not_stop_the_others()
    {
        var (code, output, err) = Run("good\tO:BAD:(A;;FA;;;BA)\nbad\tO:BAD:(A;;FA;;;\n", "-f", "-");
        Assert.Equal(2, code);
        Assert.Contains("good  (file)", output, StringComparison.Ordinal);
        Assert.Contains("1 not analysed", output, StringComparison.Ordinal);
        Assert.Contains("bad: not valid SDDL", err, StringComparison.Ordinal);
    }

    [Fact]
    public void Labels_cannot_reorder_or_colour_the_terminal()
    {
        var (_, output, err) = Run("invoice\u202Etxt.exe\tO:BAD:(A;;FA;;;BA)\n\u001b[2Jx\tO:BAD:(A;;\n", "-f", "-");
        Assert.DoesNotContain('\u202E', output);
        Assert.DoesNotContain('\u001b', output + err);
        Assert.Contains("invoice\\u{202E}txt.exe", output, StringComparison.Ordinal);
        Assert.Contains("\\u{001B}[2Jx", err, StringComparison.Ordinal);
    }

    [Fact]
    public void Input_quoted_in_an_error_is_escaped_and_shortened()
    {
        var (code, _, err) = Run("", "D:(\u001b[2J" + new string('x', 500) + ";;GA;;;WD)");
        Assert.Equal(2, code);
        Assert.DoesNotContain('\u001b', err);
        Assert.Contains("\\u{001B}[2J", err, StringComparison.Ordinal);
        Assert.True(err.Length < 400, err);
    }

    [Fact]
    public void Escaping_leaves_ordinary_text_and_paired_surrogates_alone()
    {
        Assert.Equal("C:\\Users\\Zo\u00EB\\\u6587\u6863 \U0001F600", Text.Escape("C:\\Users\\Zo\u00EB\\\u6587\u6863 \U0001F600"));
        Assert.Equal("a\\u{D800}b\\u{200F}\\u{0085}", Text.Escape("a\uD800b\u200F\u0085"));
    }

    [Fact]
    public void Input_larger_than_the_cap_is_refused_without_reading_it_all()
    {
        var (code, _, err) = Run(new Endless(), "-f", "-");
        Assert.Equal(2, code);
        Assert.Contains("more than 32 MiB", err, StringComparison.Ordinal);
    }

    private sealed class Endless : TextReader
    {
        public override int Read(char[] buffer, int index, int count)
        {
            Array.Fill(buffer, 'A', index, count);
            return count;
        }
    }

    [Fact]
    public void Labelled_lines_skip_comments_and_blank_lines()
    {
        var (code, output, _) = Run("", "--fail-on", "none", "-f", Data("folders.txt"));
        Assert.Equal(0, code);
        Assert.Contains(@"C:\Builds\drop  (file)", output, StringComparison.Ordinal);
        Assert.Contains("3 descriptors, 4 findings: 1 critical, 1 high, 1 medium, 1 low", output, StringComparison.Ordinal);
    }

    [Fact]
    public void Get_Acl_JSON_says_which_objects_are_files_and_which_are_keys()
    {
        var (_, output, _) = Run("", "--format", "json", "-f", Data("get-acl.json"));
        using var doc = JsonDocument.Parse(output);
        var results = doc.RootElement.GetProperty("results").EnumerateArray().ToList();
        Assert.Equal(["file", "registry"], results.Select(r => r.GetProperty("type").GetString()));
        Assert.Equal(@"HKEY_LOCAL_MACHINE\SOFTWARE\ExampleVendor\Agent", results[1].GetProperty("label").GetString());
        Assert.Equal("SW103", results[1].GetProperty("findings")[0].GetProperty("rule").GetString());
    }

    [Fact]
    public void Get_ADObject_JSON_supplies_class_and_group_identity()
    {
        var (code, output, _) = Run("", "--format", "json", "--domain-sid", "S-1-5-21-1000-2000-3000", "-f", Data("get-adobject.json"));
        Assert.Equal(1, code);
        using var doc = JsonDocument.Parse(output);
        var findings = doc.RootElement.GetProperty("results").EnumerateArray()
            .Select(r => string.Join(" ", r.GetProperty("findings").EnumerateArray().Select(f => f.GetProperty("rule").GetString() + ":" + f.GetProperty("severity").GetString())))
            .ToList();
        Assert.Equal(["SW105:critical", "SW107:critical", "SW106:high SW111:low"], findings);
    }

    [Fact]
    public void SARIF_output_carries_every_rule_and_points_at_the_input_line()
    {
        var (_, output, _) = Run("", "--format", "sarif", "-f", Data("folders.txt"));
        using var doc = JsonDocument.Parse(output);
        Assert.Equal("2.1.0", doc.RootElement.GetProperty("version").GetString());
        var run = doc.RootElement.GetProperty("runs")[0];
        Assert.Equal(12, run.GetProperty("tool").GetProperty("driver").GetProperty("rules").GetArrayLength());
        var first = run.GetProperty("results")[0];
        Assert.Equal("SW103", first.GetProperty("ruleId").GetString());
        Assert.Equal("error", first.GetProperty("level").GetString());
        var location = first.GetProperty("locations")[0].GetProperty("physicalLocation");
        Assert.EndsWith("testdata/folders.txt", location.GetProperty("artifactLocation").GetProperty("uri").GetString(), StringComparison.Ordinal);
        Assert.Equal(3, location.GetProperty("region").GetProperty("startLine").GetInt32());
    }

    [Fact]
    public void A_caller_with_a_deny_only_group_is_shown_beside_the_named_principals()
    {
        var (_, output, _) = Run("", "--as", "BA,S-1-5-21-1000-2000-3000-1105", "--deny-only", "BA",
            "O:SYD:(D;;FW;;;BA)(A;;FA;;;BA)(A;;FR;;;S-1-5-21-1000-2000-3000-1105)");
        var line = output.Split('\n').Single(l => l.Contains("caller (", StringComparison.Ordinal));
        // The deny for the deny-only group still matches, and FW includes READ_CONTROL and SYNCHRONIZE.
        Assert.EndsWith("  READ_DATA, READ_EA, READ_ATTRIBUTES", line, StringComparison.Ordinal);
    }

    [Fact]
    public void Help_version_and_rules_exit_zero()
    {
        Assert.Contains("usage: sddlwarden", Run("", "--help").Out, StringComparison.Ordinal);
        Assert.Equal("sddlwarden 0.1.0\n", Run("", "--version").Out);
        Assert.Equal(12, Run("", "--rules").Out.Split('\n', StringSplitOptions.RemoveEmptyEntries).Length);
    }
}
