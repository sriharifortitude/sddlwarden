namespace SddlWarden.Sddl;

public sealed class SddlParseException(string message, int position) : Exception(message)
{
    public int Position { get; } = position;
}

/// <summary>
/// Reads SDDL the way ConvertStringSecurityDescriptorToSecurityDescriptorW does, including the
/// parts no documentation mentions: each component runs to the character before the next colon;
/// the number of ACEs is the number of semicolons divided by five, and anything after the last of
/// them is ignored; spaces are allowed in some places and not others. Where it accepts a string,
/// it builds the descriptor Windows would; where Windows refuses one, so does this. The few
/// deliberate differences are listed in the README.
/// </summary>
public static class SddlParser
{
    private static readonly (string Code, AceType Type)[] AceTypes =
    [
        ("A", AceType.AccessAllowed), ("D", AceType.AccessDenied),
        ("OA", AceType.AccessAllowedObject), ("OD", AceType.AccessDeniedObject),
        ("AU", AceType.SystemAudit), ("OU", AceType.SystemAuditObject),
        ("ML", AceType.MandatoryLabel),
    ];

    private static readonly (string Code, AceFlags Flag)[] FlagCodes =
    [
        ("OI", AceFlags.ObjectInherit), ("CI", AceFlags.ContainerInherit),
        ("NP", AceFlags.NoPropagateInherit), ("IO", AceFlags.InheritOnly),
        ("ID", AceFlags.Inherited), ("SA", AceFlags.SuccessfulAccess),
        ("FA", AceFlags.FailedAccess), ("CR", AceFlags.Critical),
    ];

    private const AceFlags InheritanceFlags =
        AceFlags.ObjectInherit | AceFlags.ContainerInherit | AceFlags.NoPropagateInherit
        | AceFlags.InheritOnly | AceFlags.Inherited;

    private const string NoAccessControl = "NO_ACCESS_CONTROL";

    public static SecurityDescriptor Parse(string text, SddlOptions? options = null)
    {
        ArgumentNullException.ThrowIfNull(text);
        options ??= SddlOptions.Default;
        Sid? owner = null, group = null;
        Acl? dacl = null, sacl = null;
        var seen = new HashSet<char>();
        var p = 0;
        while (true)
        {
            while (p < text.Length && text[p] == ' ')
            {
                p++;
            }
            if (p >= text.Length)
            {
                break;
            }
            var c = text[p];
            if (c is not ('O' or 'G' or 'D' or 'S') || p + 1 >= text.Length || text[p + 1] != ':')
            {
                throw new SddlParseException("expected O:, G:, D: or S:", p);
            }
            if (!seen.Add(c))
            {
                throw new SddlParseException($"{c}: appears twice", p);
            }
            p += 2;
            var colon = text.IndexOf(':', p);
            var end = colon < 0 ? text.Length : colon - 1;
            if (end < p)
            {
                throw new SddlParseException($"{c}: is empty", p);
            }
            var token = text[..end];
            switch (c)
            {
                case 'O':
                    owner = ReadOwnerOrGroup(token, Following(text, end), ref p, options);
                    break;
                case 'G':
                    group = ReadOwnerOrGroup(token, Following(text, end), ref p, options);
                    break;
                case 'D':
                    dacl = ReadAcl(token, p, dacl: true, options);
                    p = end;
                    break;
                default:
                    sacl = ReadAcl(token, p, dacl: false, options);
                    p = end;
                    break;
            }
        }
        return new SecurityDescriptor(owner, group, dacl, sacl);
    }

    private static char Following(string text, int end) => end < text.Length ? text[end] : '\0';

    private static Sid ReadOwnerOrGroup(string t, char following, ref int p, SddlOptions options)
    {
        if (TryAlias(t, p, options, out var aliased))
        {
            p += 2;
            return aliased;
        }
        var literal = SidText.ParseLiteral(t[p..], following) ?? throw new SddlParseException("not a SID", p);
        p = t.Length;
        return literal;
    }

    private static bool TryAlias(string t, int p, SddlOptions options, out Sid sid)
    {
        sid = null!;
        if (p + 1 >= t.Length || t[p] >= 128 || t[p + 1] >= 128)
        {
            return false;
        }
        var alias = WellKnownSids.Find(t.Substring(p, 2));
        if (alias is null || options.AliasesUnknown.Contains(alias.Code))
        {
            return false;
        }
        sid = options.Resolve(alias)
            ?? throw new SddlParseException($"{alias.Code} is relative to a domain or machine that was not given", p);
        return true;
    }

    private static Acl ReadAcl(string t, int p, bool dacl, SddlOptions options)
    {
        var semicolons = 0;
        for (var i = p; i < t.Length; i++)
        {
            if (t[i] == ';')
            {
                semicolons++;
            }
        }
        if (semicolons % 5 != 0)
        {
            throw new SddlParseException("an ACE has the wrong number of fields", p);
        }
        var aceCount = semicolons / 5;

        var flags = AclFlags.None;
        var isNull = false;
        while (true)
        {
            SkipSpaces(t, ref p);
            if (p >= t.Length || t[p] == '(')
            {
                break;
            }
            if (char.ToUpperInvariant(t[p]) == 'P')
            {
                flags |= AclFlags.Protected;
                p++;
            }
            else if (Matches(t, p, "AI"))
            {
                flags |= AclFlags.AutoInherited;
                p += 2;
            }
            else if (Matches(t, p, "AR"))
            {
                flags |= AclFlags.AutoInheritRequired;
                p += 2;
            }
            else if (Matches(t, p, NoAccessControl))
            {
                isNull = true;
                p += NoAccessControl.Length;
                SkipSpaces(t, ref p);
                if (p < t.Length)
                {
                    throw new SddlParseException("nothing may follow NO_ACCESS_CONTROL", p);
                }
                break;
            }
            else
            {
                break;
            }
        }

        var aces = new List<Ace>();
        if (aceCount == 0)
        {
            // Windows ignores opening parentheses here, and nothing else.
            while (p < t.Length && t[p] == '(')
            {
                p++;
            }
            if (p < t.Length)
            {
                throw new SddlParseException("unexpected text in an ACL", p);
            }
        }
        var size = 8;
        for (var i = 0; i < aceCount; i++)
        {
            SkipSpaces(t, ref p);
            if (p < t.Length && t[p] == '(')
            {
                p++;
            }
            var ace = ReadAce(t, ref p, dacl, options);
            if (p < t.Length && t[p] == '(')
            {
                p++;
            }
            size += ace.BinaryLength;
            if (size > Acl.MaxBinaryLength)
            {
                throw new SddlParseException("the ACL is larger than 64 KiB", p);
            }
            aces.Add(ace);
        }
        return new Acl(flags, isNull, aces);
    }

    private static Ace ReadAce(string t, ref int p, bool dacl, SddlOptions options)
    {
        var start = p;
        SkipSpaces(t, ref p);
        var typeEnd = t.IndexOf(';', p);
        if (typeEnd < 0)
        {
            throw new SddlParseException("an ACE ends early", p);
        }
        var typeText = t[p..typeEnd];
        AceType? found = null;
        foreach (var (code, ty) in AceTypes)
        {
            if (string.Equals(code, typeText, StringComparison.OrdinalIgnoreCase) && typeText.All(char.IsAscii))
            {
                found = ty;
            }
        }
        if (found is not { } type)
        {
            throw new SddlParseException($"unknown or unsupported ACE type '{typeText}'", p);
        }
        var inDacl = type is AceType.AccessAllowed or AceType.AccessDenied or AceType.AccessAllowedObject or AceType.AccessDeniedObject;
        if (inDacl != dacl)
        {
            throw new SddlParseException($"ACE type {typeText} does not belong in a {(dacl ? "DACL" : "SACL")}", p);
        }
        p = typeEnd + 1;

        var flags = AceFlags.None;
        SkipSpaces(t, ref p);
        while (p < t.Length && t[p] != ';')
        {
            SkipSpaces(t, ref p);
            var at = p;
            var flag = FlagCodes.FirstOrDefault(f => Matches(t, at, f.Code));
            if (flag.Code is null)
            {
                throw new SddlParseException("unknown ACE flag", p);
            }
            flags |= flag.Flag;
            p += 2;
        }
        p++;
        var allowed = InheritanceFlags | type switch
        {
            AceType.AccessAllowed => AceFlags.Critical,
            AceType.SystemAudit or AceType.SystemAuditObject => AceFlags.SuccessfulAccess | AceFlags.FailedAccess,
            _ => AceFlags.None,
        };
        if ((flags & ~allowed) != 0)
        {
            throw new SddlParseException("ACE flag not valid for this ACE type", p);
        }

        var label = type == AceType.MandatoryLabel;
        uint mask = 0;
        SkipSpaces(t, ref p);
        while (p < t.Length && t[p] != ';')
        {
            SkipSpaces(t, ref p);
            if (p + 1 < t.Length && RightsText.Lookup(t[p], t[p + 1], label) is { } right)
            {
                mask |= right;
                p += 2;
            }
            else if (CrtNumbers.Parse(t, ref p, 0, false, out var number))
            {
                mask |= (uint)number;
            }
            else
            {
                throw new SddlParseException("unknown access right", p);
            }
        }
        if (p >= t.Length)
        {
            throw new SddlParseException("an ACE ends early", p);
        }
        p++;
        if (label && mask > 0x7)
        {
            throw new SddlParseException("a mandatory label allows only NW, NR and NX", p);
        }

        var objectType = ReadGuid(t, ref p);
        var inheritedObjectType = ReadGuid(t, ref p);
        var isObject = type is AceType.AccessAllowedObject or AceType.AccessDeniedObject or AceType.SystemAuditObject;
        if (!isObject && (objectType is not null || inheritedObjectType is not null))
        {
            throw new SddlParseException("only object ACEs (OA, OD, OU) carry GUIDs", p);
        }
        if (isObject && objectType is null && inheritedObjectType is null)
        {
            type = type switch
            {
                AceType.AccessAllowedObject => AceType.AccessAllowed,
                AceType.AccessDeniedObject => AceType.AccessDenied,
                _ => AceType.SystemAudit,
            };
        }

        SkipSpaces(t, ref p);
        Sid sid;
        if (TryAlias(t, p, options, out var aliased))
        {
            sid = aliased;
            p += 2;
            SkipSpaces(t, ref p);
        }
        else
        {
            var end = t.IndexOfAny([';', ')'], p);
            if (end < 0)
            {
                throw new SddlParseException("an ACE ends early", p);
            }
            sid = SidText.ParseLiteral(t[p..end]) ?? throw new SddlParseException("not a SID", p);
            p = end;
        }
        if (p >= t.Length || t[p] != ')')
        {
            throw new SddlParseException(p < t.Length && t[p] == ';'
                ? "conditional and resource-attribute ACEs are not supported"
                : "expected ) to end the ACE", p);
        }
        p++;
        if (label && (sid.UnresolvedAlias is not null || sid.Authority != 16))
        {
            throw new SddlParseException("a mandatory label's SID must be an integrity level (S-1-16-...)", start);
        }
        return new Ace(type, flags, mask, objectType, inheritedObjectType, sid);
    }

    private static Guid? ReadGuid(string t, ref int p)
    {
        SkipSpaces(t, ref p);
        if (p < t.Length && t[p] == ';')
        {
            p++;
            return null;
        }
        var end = t.IndexOf(';', p);
        if (end < 0)
        {
            throw new SddlParseException("an ACE ends early", p);
        }
        var text = t[p..end].TrimEnd(' ');
        if (!IsGuidText(text) || !Guid.TryParseExact(text, "D", out var guid))
        {
            throw new SddlParseException("not a GUID", p);
        }
        // Windows steps over 36 characters and one separator, wherever the separator really is.
        p += 37;
        return guid;
    }

    private static bool IsGuidText(string s)
    {
        if (s.Length != 36)
        {
            return false;
        }
        for (var i = 0; i < s.Length; i++)
        {
            var dash = i is 8 or 13 or 18 or 23;
            if (dash ? s[i] != '-' : !char.IsAsciiHexDigit(s[i]))
            {
                return false;
            }
        }
        return true;
    }

    private static bool Matches(string t, int p, string code) =>
        p + code.Length <= t.Length
        && string.Compare(t, p, code, 0, code.Length, StringComparison.OrdinalIgnoreCase) == 0
        && t.AsSpan(p, code.Length).ToString().All(char.IsAscii);

    private static void SkipSpaces(string t, ref int p)
    {
        while (p < t.Length && t[p] == ' ')
        {
            p++;
        }
    }
}
