using System.Globalization;
using System.Text;
using System.Text.Json;
using SddlWarden.Access;
using SddlWarden.Analysis;

namespace SddlWarden.Cli;

internal static class Output
{
    private const string InformationUri = "https://github.com/sriharifortitude/sddlwarden";

    public static string KindName(ObjectKind kind) => kind switch
    {
        ObjectKind.File => "file",
        ObjectKind.Directory => "directory",
        ObjectKind.RegistryKey => "registry",
        ObjectKind.Service => "service",
        _ => "ad",
    };

    private static string Lower(Severity s) => s.ToString().ToLowerInvariant();

    private static string Hex(uint mask) => "0x" + mask.ToString("x", CultureInfo.InvariantCulture);

    public static void Terminal(List<Result> results, TextWriter w)
    {
        var sb = new StringBuilder();
        foreach (var r in results)
        {
            if (r.Report is not { } report)
            {
                continue;
            }
            var target = report.Target;
            var cls = target.ObjectClass is null ? "" : ", " + Text.Escape(target.ObjectClass);
            sb.Append(CultureInfo.InvariantCulture, $"{Text.Escape(r.Item.Label)}  ({KindName(target.Kind)}{cls})\n");
            sb.Append(CultureInfo.InvariantCulture, $"  {report.Canonical}\n");
            var rows = report.Access.ToList();
            if (r.Caller is not null)
            {
                rows.Add(r.Caller);
            }
            if (rows.Count > 0)
            {
                sb.Append("  who can do what\n");
                var width = rows.Max(a => Text.Escape(a.Display).Length);
                foreach (var a in rows)
                {
                    var rights = a.Names.Count == 0 ? "nothing" : string.Join(", ", a.Names);
                    sb.Append(CultureInfo.InvariantCulture, $"    {Text.Escape(a.Display).PadRight(width)}  {rights}\n");
                    foreach (var o in a.ObjectRights)
                    {
                        sb.Append(CultureInfo.InvariantCulture, $"    {"".PadRight(width)}  + {o}\n");
                    }
                }
            }
            if (report.Findings.Count > 0)
            {
                sb.Append("  findings\n");
                foreach (var f in report.Findings.OrderByDescending(f => f.Severity))
                {
                    sb.Append(CultureInfo.InvariantCulture, $"    {Lower(f.Severity),-8}  {f.Rule.Id}  {f.Rule.Title}\n");
                    sb.Append(CultureInfo.InvariantCulture, $"    {"",-8}  {"",-5}  {Text.Escape(f.Message)}\n");
                }
            }
            sb.Append('\n');
        }
        var all = results.Where(r => r.Report is not null).SelectMany(r => r.Report!.Findings).ToList();
        var counts = Enum.GetValues<Severity>().Reverse()
            .Select(s => (s, n: all.Count(f => f.Severity == s))).Where(t => t.n > 0)
            .Select(t => $"{t.n} {Lower(t.s)}");
        var analysed = results.Count(r => r.Report is not null);
        sb.Append(CultureInfo.InvariantCulture, $"{analysed} descriptor{(analysed == 1 ? "" : "s")}, {all.Count} finding{(all.Count == 1 ? "" : "s")}");
        if (all.Count > 0)
        {
            sb.Append(": ").Append(string.Join(", ", counts));
        }
        var errors = results.Count(r => r.Error is not null);
        if (errors > 0)
        {
            sb.Append(CultureInfo.InvariantCulture, $"; {errors} not analysed");
        }
        sb.Append('\n');
        w.Write(sb.ToString());
    }

    private static Utf8JsonWriter Writer(Stream s) => new(s, new JsonWriterOptions { Indented = true, NewLine = "\n" });

    private static void Flush(MemoryStream ms, TextWriter w)
    {
        w.Write(Encoding.UTF8.GetString(ms.ToArray()));
        w.Write('\n');
    }

    public static void Json(List<Result> results, TextWriter w)
    {
        using var ms = new MemoryStream();
        using (var j = Writer(ms))
        {
            j.WriteStartObject();
            j.WriteString("tool", "sddlwarden");
            j.WriteString("version", Program.Version);
            j.WriteStartArray("results");
            foreach (var r in results)
            {
                j.WriteStartObject();
                j.WriteString("label", r.Item.Label);
                if (r.Item.Source is not null)
                {
                    j.WriteString("source", r.Item.Source);
                }
                if (r.Item.Line is { } line)
                {
                    j.WriteNumber("line", line);
                }
                if (r.Error is not null)
                {
                    j.WriteString("error", r.Error);
                    j.WriteEndObject();
                    continue;
                }
                var report = r.Report!;
                j.WriteString("type", KindName(report.Target.Kind));
                if (report.Target.ObjectClass is not null)
                {
                    j.WriteString("class", report.Target.ObjectClass);
                }
                j.WriteString("canonical", report.Canonical);
                j.WriteStartArray("access");
                foreach (var a in report.Access)
                {
                    Access(j, a);
                }
                j.WriteEndArray();
                if (r.Caller is not null)
                {
                    j.WritePropertyName("caller");
                    Access(j, r.Caller);
                }
                j.WriteStartArray("findings");
                foreach (var f in report.Findings)
                {
                    j.WriteStartObject();
                    j.WriteString("rule", f.Rule.Id);
                    j.WriteString("severity", Lower(f.Severity));
                    j.WriteString("title", f.Rule.Title);
                    j.WriteString("message", f.Message);
                    if (f.AceIndex is { } ace)
                    {
                        j.WriteNumber("ace", ace);
                    }
                    if (f.Principal is not null)
                    {
                        j.WriteString("principal", f.Principal.ToString());
                    }
                    j.WriteEndObject();
                }
                j.WriteEndArray();
                j.WriteEndObject();
            }
            j.WriteEndArray();
            j.WriteEndObject();
        }
        Flush(ms, w);
    }

    private static void Access(Utf8JsonWriter j, PrincipalAccess a)
    {
        j.WriteStartObject();
        if (a.Principal is not null)
        {
            j.WriteString("sid", a.Principal.ToString());
        }
        j.WriteString("display", a.Display);
        j.WriteString("mask", Hex(a.Rights));
        j.WriteStartArray("rights");
        foreach (var n in a.Names)
        {
            j.WriteStringValue(n);
        }
        j.WriteEndArray();
        j.WriteStartArray("objectRights");
        foreach (var n in a.ObjectRights)
        {
            j.WriteStringValue(n);
        }
        j.WriteEndArray();
        j.WriteEndObject();
    }

    private static string Level(Severity s) => s switch
    {
        Severity.Critical or Severity.High => "error",
        Severity.Medium => "warning",
        _ => "note",
    };

    public static void Sarif(List<Result> results, TextWriter w, string version)
    {
        using var ms = new MemoryStream();
        using (var j = Writer(ms))
        {
            j.WriteStartObject();
            j.WriteString("$schema", "https://json.schemastore.org/sarif-2.1.0.json");
            j.WriteString("version", "2.1.0");
            j.WriteStartArray("runs");
            j.WriteStartObject();
            j.WriteStartObject("tool");
            j.WriteStartObject("driver");
            j.WriteString("name", "sddlwarden");
            j.WriteString("version", version);
            j.WriteString("informationUri", InformationUri);
            j.WriteStartArray("rules");
            foreach (var rule in Rules.All)
            {
                j.WriteStartObject();
                j.WriteString("id", rule.Id);
                j.WriteString("name", string.Concat(rule.Title.Split(' ', '-', '(', ')').Where(p => p.Length > 0).Select(p => char.ToUpperInvariant(p[0]) + p[1..])));
                j.WriteStartObject("shortDescription");
                j.WriteString("text", rule.Title);
                j.WriteEndObject();
                j.WriteStartObject("fullDescription");
                j.WriteString("text", rule.Description);
                j.WriteEndObject();
                j.WriteString("helpUri", $"{InformationUri}#rules");
                j.WriteStartObject("defaultConfiguration");
                j.WriteString("level", Level(rule.Severity));
                j.WriteEndObject();
                j.WriteStartObject("properties");
                j.WriteString("severity", Lower(rule.Severity));
                j.WriteStartArray("tags");
                j.WriteStringValue("security");
                j.WriteEndArray();
                j.WriteEndObject();
                j.WriteEndObject();
            }
            j.WriteEndArray();
            j.WriteEndObject();
            j.WriteEndObject();

            j.WriteStartArray("invocations");
            j.WriteStartObject();
            j.WriteBoolean("executionSuccessful", results.All(r => r.Error is null));
            j.WriteStartArray("toolExecutionNotifications");
            foreach (var r in results.Where(r => r.Error is not null))
            {
                j.WriteStartObject();
                j.WriteString("level", "error");
                j.WriteStartObject("message");
                j.WriteString("text", $"{r.Item.Label}: {r.Error}");
                j.WriteEndObject();
                j.WriteEndObject();
            }
            j.WriteEndArray();
            j.WriteEndObject();
            j.WriteEndArray();

            j.WriteStartArray("results");
            foreach (var r in results.Where(r => r.Report is not null))
            {
                foreach (var f in r.Report!.Findings)
                {
                    j.WriteStartObject();
                    j.WriteString("ruleId", f.Rule.Id);
                    j.WriteNumber("ruleIndex", Rules.All.ToList().IndexOf(f.Rule));
                    j.WriteString("level", Level(f.Severity));
                    j.WriteStartObject("message");
                    j.WriteString("text", f.Message);
                    j.WriteEndObject();
                    j.WriteStartArray("locations");
                    j.WriteStartObject();
                    if (r.Item.Source is { } source && source != "stdin" && r.Item.Line is { } line)
                    {
                        j.WriteStartObject("physicalLocation");
                        j.WriteStartObject("artifactLocation");
                        j.WriteString("uri", source.Replace('\\', '/'));
                        j.WriteEndObject();
                        j.WriteStartObject("region");
                        j.WriteNumber("startLine", line);
                        j.WriteEndObject();
                        j.WriteEndObject();
                    }
                    j.WriteStartArray("logicalLocations");
                    j.WriteStartObject();
                    j.WriteString("name", r.Item.Label);
                    j.WriteString("kind", "resource");
                    j.WriteEndObject();
                    j.WriteEndArray();
                    j.WriteEndObject();
                    j.WriteEndArray();
                    j.WriteStartObject("properties");
                    j.WriteString("severity", Lower(f.Severity));
                    j.WriteString("descriptor", r.Report.Canonical);
                    if (f.AceIndex is { } ace)
                    {
                        j.WriteNumber("ace", ace);
                    }
                    j.WriteEndObject();
                    j.WriteEndObject();
                }
            }
            j.WriteEndArray();
            j.WriteEndObject();
            j.WriteEndArray();
            j.WriteEndObject();
        }
        Flush(ms, w);
    }
}
