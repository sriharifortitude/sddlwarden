using System.Text;
using System.Text.Json;
using SddlWarden.Access;

namespace SddlWarden.Cli;

/// <summary>One descriptor to analyse, with whatever its source said about the object.</summary>
internal sealed record Item(string Label, string? Sddl, string? Source = null, int? Line = null)
{
    public ObjectKind? Kind { get; init; }

    public string? ObjectClass { get; init; }

    public string? ObjectSid { get; init; }

    public string? Name { get; init; }

    public string? Error { get; init; }
}

internal sealed class InputException(string message) : Exception(message);

internal static class Inputs
{
    /// <summary>Largest input read from one file or from stdin. A DACL holds at most 64 KiB of ACEs, a few hundred KiB as text.</summary>
    public const int MaxChars = 32 * 1024 * 1024;

    public static string ReadBounded(TextReader reader, string name)
    {
        var buffer = new char[81920];
        var sb = new StringBuilder();
        int n;
        while ((n = reader.Read(buffer, 0, buffer.Length)) > 0)
        {
            if (sb.Length + n > MaxChars)
            {
                throw new InputException($"{name}: more than {MaxChars / (1024 * 1024)} MiB; split the input");
            }
            sb.Append(buffer, 0, n);
        }
        return sb.ToString();
    }

    public static string ReadFile(string path)
    {
        var info = new FileInfo(path);
        if (!info.Exists)
        {
            throw new InputException($"{Text.Escape(path)}: no such file");
        }
        // UTF-8 is at least one byte a character, so the byte length bounds the character count.
        if (info.Length > 4L * MaxChars)
        {
            throw new InputException($"{Text.Escape(path)}: more than {MaxChars / (1024 * 1024)} MiB; split the input");
        }
        using var reader = new StreamReader(path, Encoding.UTF8, detectEncodingFromByteOrderMarks: true);
        return ReadBounded(reader, Text.Escape(path));
    }

    /// <summary>Lines of <c>[label TAB] SDDL</c>, or the JSON that Get-Acl or Get-ADObject piped to ConvertTo-Json writes.</summary>
    public static IEnumerable<Item> Parse(string content, string source)
    {
        content = content.TrimStart('\uFEFF');
        var start = content.AsSpan().TrimStart(" \t\r\n\uFEFF");
        return !start.IsEmpty && start[0] is '[' or '{' ? Json(content, source) : Lines(content, source);
    }

    private static IEnumerable<Item> Lines(string content, string source)
    {
        var line = 0;
        foreach (var raw in content.Split('\n'))
        {
            line++;
            var text = raw.TrimEnd('\r');
            if (text.Trim().Length == 0 || text.TrimStart().StartsWith('#'))
            {
                continue;
            }
            var tab = text.IndexOf('\t', StringComparison.Ordinal);
            var label = tab < 0 ? $"{source}:{line}" : text[..tab];
            yield return new Item(label, tab < 0 ? text : text[(tab + 1)..], source, line);
        }
    }

    private static List<Item> Json(string content, string source)
    {
        JsonDocument doc;
        try
        {
            doc = JsonDocument.Parse(content, new JsonDocumentOptions { MaxDepth = 64, AllowTrailingCommas = true });
        }
        catch (JsonException e)
        {
            throw new InputException($"{source}: not valid JSON ({e.Message})");
        }
        using (doc)
        {
            var elements = doc.RootElement.ValueKind == JsonValueKind.Array
                ? doc.RootElement.EnumerateArray().ToList()
                : [doc.RootElement];
            return elements.Select((e, i) => FromJson(e, $"{source}[{i}]", source)).ToList();
        }
    }

    private static Item FromJson(JsonElement e, string fallback, string source)
    {
        if (e.ValueKind != JsonValueKind.Object)
        {
            return new Item(fallback, null, source) { Error = "not a JSON object" };
        }
        var path = String(e, "Path");
        var ntsd = Get(e, "nTSecurityDescriptor");
        var sddl = String(e, "Sddl")
            ?? (ntsd is { ValueKind: JsonValueKind.Object } o ? String(o, "Sddl") : null)
            ?? (ntsd is { ValueKind: JsonValueKind.String } s ? s.GetString() : null);
        ObjectKind? kind = null;
        if (path is not null)
        {
            if (path.Contains("FileSystem::", StringComparison.OrdinalIgnoreCase))
            {
                kind = ObjectKind.File;
            }
            else if (path.Contains("Registry::", StringComparison.OrdinalIgnoreCase))
            {
                kind = ObjectKind.RegistryKey;
            }
            else if (path.Contains("ActiveDirectory:", StringComparison.OrdinalIgnoreCase))
            {
                kind = ObjectKind.DirectoryObject;
            }
            var provider = path.IndexOf("::", StringComparison.Ordinal);
            path = provider < 0 ? path : path[(provider + 2)..];
        }
        if (ntsd is not null)
        {
            kind = ObjectKind.DirectoryObject;
        }
        var dn = String(e, "DistinguishedName");
        var name = String(e, "Name") ?? String(e, "SamAccountName");
        var cls = Get(e, "ObjectClass") is { } c
            ? c.ValueKind == JsonValueKind.Array ? c.EnumerateArray().Select(x => x.ToString()).LastOrDefault() : c.ToString()
            : null;
        var sid = Get(e, "ObjectSid") is { } os
            ? os.ValueKind == JsonValueKind.Object ? String(os, "Value") : os.ValueKind == JsonValueKind.String ? os.GetString() : null
            : null;
        return new Item(path ?? dn ?? name ?? fallback, sddl, source)
        {
            Kind = kind,
            ObjectClass = cls,
            ObjectSid = sid,
            Name = name ?? dn,
            Error = sddl is null ? "no Sddl or nTSecurityDescriptor.Sddl property" : null,
        };
    }

    private static JsonElement? Get(JsonElement e, string name)
    {
        foreach (var p in e.EnumerateObject())
        {
            if (string.Equals(p.Name, name, StringComparison.OrdinalIgnoreCase))
            {
                return p.Value;
            }
        }
        return null;
    }

    private static string? String(JsonElement e, string name) =>
        Get(e, name) is { ValueKind: JsonValueKind.String } v ? v.GetString() : null;
}
