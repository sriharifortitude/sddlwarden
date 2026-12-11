using System.Reflection;
using SddlWarden.Access;
using SddlWarden.Analysis;
using SddlWarden.Sddl;

namespace SddlWarden.Cli;

internal sealed record Options
{
    public List<string> Descriptors { get; } = [];

    public List<string> Files { get; } = [];

    public ObjectKind? Kind { get; set; }

    public string? ObjectClass { get; set; }

    public List<string> As { get; } = [];

    public List<string> DenyOnly { get; } = [];

    public string? DomainSid { get; set; }

    public string Format { get; set; } = "text";

    public Severity? FailOn { get; set; } = Severity.High;
}

internal sealed record Result(Item Item, Report? Report, PrincipalAccess? Caller, string? Error);

public static class Program
{
    private const string Usage = """
        usage: sddlwarden [options] [SDDL ...]

        Reads Windows security descriptors in SDDL, says who can do what, and flags dangerous grants.

          -f, --file PATH        read descriptors from PATH ('-' for stdin): one per line, optionally
                                 "label<TAB>SDDL", or the JSON of Get-Acl / Get-ADObject | ConvertTo-Json
          -t, --type TYPE        file, directory, registry, service or ad (default file; JSON input
                                 says file, registry or ad itself)
              --class CLASS      AD object class (user, group, computer, domainDNS, ...)
              --as SID[,SID]     also show the access of a caller holding these SIDs (aliases or S-1-...)
              --deny-only SID[,SID]
                                 SIDs that caller holds for deny only, as UAC leaves Administrators
              --domain-sid SID   resolve DA, DU, EA and the other domain aliases
              --format FORMAT    text, json or sarif (default text)
              --fail-on LEVEL    exit 1 on a finding at or above LEVEL: critical, high, medium, low,
                                 info or none (default high)
              --rules            list the rules
          -h, --help             show this help
              --version          show the version

        Exit status: 0 no finding at or above --fail-on, 1 at least one, 2 a usage or parse error.
        """;

    public static int Main(string[] args)
    {
        // Redirected streams are UTF-8 whatever the console code page, so that piped JSON and
        // non-ASCII paths survive; a BOM on input is honoured.
        var utf8 = new System.Text.UTF8Encoding(false);
        using var stdin = Console.IsInputRedirected
            ? new StreamReader(Console.OpenStandardInput(), utf8, detectEncodingFromByteOrderMarks: true)
            : Console.In;
        var stdout = Console.IsOutputRedirected ? new StreamWriter(Console.OpenStandardOutput(), utf8) : Console.Out;
        try
        {
            return Run(args, stdin, stdout, Console.Error);
        }
        finally
        {
            stdout.Flush();
        }
    }

    public static int Run(string[] args, TextReader stdin, TextWriter stdout, TextWriter stderr)
    {
        ArgumentNullException.ThrowIfNull(args);
        ArgumentNullException.ThrowIfNull(stdin);
        ArgumentNullException.ThrowIfNull(stdout);
        ArgumentNullException.ThrowIfNull(stderr);
        Options options;
        try
        {
            var parsed = ParseArgs(args, stdout);
            if (parsed is null)
            {
                return 0;
            }
            options = parsed;
        }
        catch (InputException e)
        {
            stderr.WriteLine($"sddlwarden: {Text.Escape(e.Message)}");
            stderr.WriteLine("Run 'sddlwarden --help' for usage.");
            return 2;
        }

        SddlOptions sddlOptions;
        AccessToken? token;
        List<Item> items;
        try
        {
            sddlOptions = new SddlOptions { DomainSid = options.DomainSid is null ? null : ParseSid(options.DomainSid, "--domain-sid", SddlOptions.Default) };
            token = options.As.Count == 0 ? null : CallerToken(options, sddlOptions);
            items = Collect(options, stdin);
        }
        catch (InputException e)
        {
            stderr.WriteLine($"sddlwarden: {Text.Escape(e.Message)}");
            return 2;
        }
        if (items.Count == 0)
        {
            stderr.WriteLine("sddlwarden: no descriptors given");
            stderr.WriteLine("Run 'sddlwarden --help' for usage.");
            return 2;
        }

        var results = items.Select(item => Analyse(item, options, sddlOptions, token)).ToList();
        switch (options.Format)
        {
            case "json":
                Output.Json(results, stdout);
                break;
            case "sarif":
                Output.Sarif(results, stdout, Version);
                break;
            default:
                Output.Terminal(results, stdout);
                break;
        }
        foreach (var r in results.Where(r => r.Error is not null))
        {
            stderr.WriteLine($"sddlwarden: {Text.Escape(r.Item.Label)}: {r.Error}");
        }
        if (results.Any(r => r.Error is not null))
        {
            return 2;
        }
        return options.FailOn is { } level && results.Any(r => r.Report!.Findings.Any(f => f.Severity >= level)) ? 1 : 0;
    }

    internal static string Version =>
        typeof(Program).Assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion.Split('+')[0] ?? "0.0.0";

    private static Options? ParseArgs(string[] args, TextWriter stdout)
    {
        var o = new Options();
        var onlyDescriptors = false;
        for (var i = 0; i < args.Length; i++)
        {
            var a = args[i];
            if (onlyDescriptors || !a.StartsWith('-') || a == "-")
            {
                if (a == "-")
                {
                    o.Files.Add(a);
                }
                else
                {
                    o.Descriptors.Add(a);
                }
                continue;
            }
            string Value()
            {
                if (i + 1 >= args.Length)
                {
                    throw new InputException($"{a} needs a value");
                }
                return args[++i];
            }
            switch (a)
            {
                case "--":
                    onlyDescriptors = true;
                    break;
                case "-h" or "--help":
                    stdout.Write(Usage.ReplaceLineEndings("\n"));
                    stdout.Write('\n');
                    return null;
                case "--version":
                    stdout.Write($"sddlwarden {Version}\n");
                    return null;
                case "--rules":
                    foreach (var r in Rules.All)
                    {
                        stdout.Write($"{r.Id}  {r.Severity.ToString().ToLowerInvariant(),-8}  {r.Title}\n");
                    }
                    return null;
                case "-f" or "--file":
                    o.Files.Add(Value());
                    break;
                case "-t" or "--type":
                    o.Kind = Value().ToLowerInvariant() switch
                    {
                        "file" => ObjectKind.File,
                        "directory" or "dir" => ObjectKind.Directory,
                        "registry" or "key" => ObjectKind.RegistryKey,
                        "service" => ObjectKind.Service,
                        "ad" or "ds" => ObjectKind.DirectoryObject,
                        var v => throw new InputException($"--type: unknown type '{Text.Escape(v)}'"),
                    };
                    break;
                case "--class":
                    o.ObjectClass = Value();
                    break;
                case "--as":
                    o.As.AddRange(Value().Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries));
                    break;
                case "--deny-only":
                    o.DenyOnly.AddRange(Value().Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries));
                    break;
                case "--domain-sid":
                    o.DomainSid = Value();
                    break;
                case "--format":
                    o.Format = Value() is var f && f is "text" or "json" or "sarif" ? f : throw new InputException($"--format: unknown format '{Text.Escape(f)}'");
                    break;
                case "--fail-on":
                    o.FailOn = Value().ToLowerInvariant() switch
                    {
                        "critical" => Severity.Critical,
                        "high" => Severity.High,
                        "medium" => Severity.Medium,
                        "low" => Severity.Low,
                        "info" => Severity.Info,
                        "none" => null,
                        var v => throw new InputException($"--fail-on: unknown level '{Text.Escape(v)}'"),
                    };
                    break;
                default:
                    throw new InputException($"unknown option '{Text.Escape(a)}'");
            }
        }
        if (o.DenyOnly.Count > 0 && o.As.Count == 0)
        {
            throw new InputException("--deny-only needs --as");
        }
        return o;
    }

    private static Sid ParseSid(string text, string option, SddlOptions sddlOptions)
    {
        try
        {
            var sid = text.Length == 2 ? SddlParser.Parse("O:" + text, sddlOptions).Owner! : Sid.Parse(text);
            if (sid.UnresolvedAlias is not null)
            {
                throw new InputException($"{option}: {sid.UnresolvedAlias} needs --domain-sid");
            }
            return sid;
        }
        catch (Exception e) when (e is SddlParseException or FormatException)
        {
            throw new InputException($"{option}: '{Text.Escape(text)}' is not a SID or an alias");
        }
    }

    private static AccessToken CallerToken(Options o, SddlOptions sddlOptions)
    {
        var enabled = o.As.Select(s => ParseSid(s, "--as", sddlOptions)).SelectMany(Principals.TokenFor).ToHashSet();
        var deny = o.DenyOnly.Select(s => ParseSid(s, "--deny-only", sddlOptions)).ToHashSet();
        enabled.ExceptWith(deny);
        return new AccessToken(enabled, deny);
    }

    private static List<Item> Collect(Options o, TextReader stdin)
    {
        var items = new List<Item>();
        for (var i = 0; i < o.Descriptors.Count; i++)
        {
            items.Add(new Item($"argument {i + 1}", o.Descriptors[i]));
        }
        var stdinRead = false;
        foreach (var f in o.Files)
        {
            if (f == "-")
            {
                if (stdinRead)
                {
                    continue;
                }
                stdinRead = true;
                items.AddRange(Inputs.Parse(Inputs.ReadBounded(stdin, "stdin"), "stdin"));
            }
            else
            {
                items.AddRange(Inputs.Parse(Inputs.ReadFile(f), f));
            }
        }
        return items;
    }

    private static Result Analyse(Item item, Options o, SddlOptions sddlOptions, AccessToken? token)
    {
        if (item.Error is not null)
        {
            return new Result(item, null, null, item.Error);
        }
        SecurityDescriptor sd;
        try
        {
            sd = SddlParser.Parse(item.Sddl!, sddlOptions);
        }
        catch (SddlParseException e)
        {
            return new Result(item, null, null, $"not valid SDDL at character {e.Position + 1}: {Text.Escape(Text.Shorten(e.Message))}");
        }
        Sid? objectSid = null;
        if (item.ObjectSid is not null)
        {
            try
            {
                objectSid = Sid.Parse(item.ObjectSid);
            }
            catch (FormatException)
            {
                objectSid = null;
            }
        }
        var target = new Target(o.Kind ?? item.Kind ?? ObjectKind.File, o.ObjectClass ?? item.ObjectClass, objectSid, item.Name ?? item.Label);
        var report = Analyzer.Analyze(sd, target, sddlOptions);
        var caller = token is null ? null : Analyzer.AccessFor(sd, target, token, "caller (" + string.Join(", ", o.As) + DenyText(o) + ")", sddlOptions);
        return new Result(item, report, caller, null);
    }

    private static string DenyText(Options o) => o.DenyOnly.Count == 0 ? "" : "; deny-only " + string.Join(", ", o.DenyOnly);
}
