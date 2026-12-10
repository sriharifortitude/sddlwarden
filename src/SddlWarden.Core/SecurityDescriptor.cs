using System.Diagnostics.CodeAnalysis;

namespace SddlWarden;

public enum AceType
{
    AccessAllowed,
    AccessDenied,
    AccessAllowedObject,
    AccessDeniedObject,
    SystemAudit,
    SystemAuditObject,
    MandatoryLabel,
}

[Flags]
[SuppressMessage("Naming", "CA1711", Justification = "named as in winnt.h")]
public enum AceFlags : byte
{
    None = 0,
    ObjectInherit = 0x01,
    ContainerInherit = 0x02,
    NoPropagateInherit = 0x04,
    InheritOnly = 0x08,
    Inherited = 0x10,
    Critical = 0x20,
    SuccessfulAccess = 0x40,
    FailedAccess = 0x80,
}

[Flags]
[SuppressMessage("Naming", "CA1711", Justification = "named after the SE_DACL_* control flags")]
public enum AclFlags
{
    None = 0,
    Protected = 1,
    AutoInheritRequired = 2,
    AutoInherited = 4,
}

public sealed record Ace(AceType Type, AceFlags Flags, uint Mask, Guid? ObjectType, Guid? InheritedObjectType, Sid Sid)
{
    public bool IsObjectAce => Type is AceType.AccessAllowedObject or AceType.AccessDeniedObject or AceType.SystemAuditObject;

    public bool IsAllow => Type is AceType.AccessAllowed or AceType.AccessAllowedObject;

    public bool IsDeny => Type is AceType.AccessDenied or AceType.AccessDeniedObject;

    public bool IsInheritOnly => (Flags & AceFlags.InheritOnly) != 0;

    public bool IsInherited => (Flags & AceFlags.Inherited) != 0;

    /// <summary>Size of the binary ACE, which is what the 64 KiB limit on an ACL counts.</summary>
    public int BinaryLength => (IsObjectAce ? 12 + (ObjectType is null ? 0 : 16) + (InheritedObjectType is null ? 0 : 16) : 8) + Sid.BinaryLength;
}

/// <summary>An ACL. <see cref="IsNull"/> is SDDL's NO_ACCESS_CONTROL: present, but with no list at all.</summary>
public sealed record Acl(AclFlags Flags, bool IsNull, IReadOnlyList<Ace> Aces)
{
    public const int MaxBinaryLength = 0xFFFF;

    public int BinaryLength => 8 + Aces.Sum(a => a.BinaryLength);
}

/// <summary>A security descriptor as SDDL describes it; a null ACL means the string had no D: or S: part.</summary>
public sealed record SecurityDescriptor(Sid? Owner, Sid? Group, Acl? Dacl, Acl? Sacl);
