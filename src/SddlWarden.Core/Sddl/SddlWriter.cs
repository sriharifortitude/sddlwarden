using System.Globalization;
using System.Text;

namespace SddlWarden.Sddl;

/// <summary>Writes a descriptor the way ConvertSecurityDescriptorToStringSecurityDescriptorW does.</summary>
public static class SddlWriter
{
    private static readonly (AceFlags Flag, string Code)[] FlagOrder =
    [
        (AceFlags.ObjectInherit, "OI"), (AceFlags.ContainerInherit, "CI"),
        (AceFlags.NoPropagateInherit, "NP"), (AceFlags.InheritOnly, "IO"),
        (AceFlags.Inherited, "ID"), (AceFlags.SuccessfulAccess, "SA"),
        (AceFlags.FailedAccess, "FA"), (AceFlags.Critical, "CR"),
    ];

    public static string Write(SecurityDescriptor sd, SddlOptions? options = null)
    {
        ArgumentNullException.ThrowIfNull(sd);
        options ??= SddlOptions.Default;
        var sb = new StringBuilder();
        if (sd.Owner is not null)
        {
            sb.Append("O:").Append(FormatSid(sd.Owner, options));
        }
        if (sd.Group is not null)
        {
            sb.Append("G:").Append(FormatSid(sd.Group, options));
        }
        if (sd.Dacl is not null)
        {
            sb.Append("D:");
            WriteAcl(sb, sd.Dacl, options);
        }
        if (sd.Sacl is not null)
        {
            sb.Append("S:");
            WriteAcl(sb, sd.Sacl, options);
        }
        return sb.ToString();
    }

    public static string FormatSid(Sid sid, SddlOptions? options = null)
    {
        ArgumentNullException.ThrowIfNull(sid);
        if (sid.UnresolvedAlias is not null)
        {
            return sid.UnresolvedAlias;
        }
        return WellKnownSids.Find(sid)?.Code
            ?? (options ?? SddlOptions.Default).RelativeAliasFor(sid)?.Code
            ?? sid.ToString();
    }

    public static string FormatAce(Ace ace, SddlOptions? options = null)
    {
        ArgumentNullException.ThrowIfNull(ace);
        var sb = new StringBuilder();
        WriteAce(sb, ace, options ?? SddlOptions.Default);
        return sb.ToString();
    }

    public static string FormatMask(uint mask, bool mandatoryLabel = false) => RightsText.Format(mask, mandatoryLabel);

    private static void WriteAcl(StringBuilder sb, Acl acl, SddlOptions options)
    {
        if ((acl.Flags & AclFlags.Protected) != 0)
        {
            sb.Append('P');
        }
        if ((acl.Flags & AclFlags.AutoInheritRequired) != 0)
        {
            sb.Append("AR");
        }
        if ((acl.Flags & AclFlags.AutoInherited) != 0)
        {
            sb.Append("AI");
        }
        if (acl.IsNull)
        {
            sb.Append("NO_ACCESS_CONTROL");
            return;
        }
        foreach (var ace in acl.Aces)
        {
            WriteAce(sb, ace, options);
        }
    }

    private static void WriteAce(StringBuilder sb, Ace ace, SddlOptions options)
    {
        sb.Append('(').Append(ace.Type switch
        {
            AceType.AccessAllowed => "A",
            AceType.AccessDenied => "D",
            AceType.AccessAllowedObject => "OA",
            AceType.AccessDeniedObject => "OD",
            AceType.SystemAudit => "AU",
            AceType.SystemAuditObject => "OU",
            _ => "ML",
        }).Append(';');
        foreach (var (flag, code) in FlagOrder)
        {
            if ((ace.Flags & flag) != 0)
            {
                sb.Append(code);
            }
        }
        sb.Append(';').Append(RightsText.Format(ace.Mask, ace.Type == AceType.MandatoryLabel)).Append(';');
        sb.Append(ace.ObjectType?.ToString("D", CultureInfo.InvariantCulture)).Append(';');
        sb.Append(ace.InheritedObjectType?.ToString("D", CultureInfo.InvariantCulture)).Append(';');
        sb.Append(FormatSid(ace.Sid, options)).Append(')');
    }
}
