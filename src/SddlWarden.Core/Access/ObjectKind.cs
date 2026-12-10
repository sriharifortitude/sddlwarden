namespace SddlWarden.Access;

public readonly record struct GenericMapping(uint Read, uint Write, uint Execute, uint All)
{
    public const uint GenericRead = 0x80000000;
    public const uint GenericWrite = 0x40000000;
    public const uint GenericExecute = 0x20000000;
    public const uint GenericAll = 0x10000000;

    /// <summary>MapGenericMask: each generic bit replaced by the rights it stands for.</summary>
    public uint Map(uint mask)
    {
        var mapped = mask & ~(GenericRead | GenericWrite | GenericExecute | GenericAll);
        if ((mask & GenericRead) != 0)
        {
            mapped |= Read;
        }
        if ((mask & GenericWrite) != 0)
        {
            mapped |= Write;
        }
        if ((mask & GenericExecute) != 0)
        {
            mapped |= Execute;
        }
        if ((mask & GenericAll) != 0)
        {
            mapped |= All;
        }
        return mapped;
    }
}

public enum ObjectKind
{
    File,
    Directory,
    RegistryKey,
    Service,
    DirectoryObject,
}

/// <summary>
/// What each object type calls its rights, and how its generic rights map. File and registry
/// mappings are the kernel's own (the oracle reads them with NtQueryObject); the service and
/// Active Directory ones are the documented constants of the SCM (winsvc.h) and of AD (MS-ADTS
/// 5.1.3.3), which run in user mode and cannot be asked.
/// </summary>
public static class ObjectKinds
{
    public static GenericMapping MappingOf(ObjectKind kind) => kind switch
    {
        ObjectKind.File or ObjectKind.Directory => new(0x120089, 0x120116, 0x1200A0, 0x1F01FF),
        ObjectKind.RegistryKey => new(0x20019, 0x20006, 0x20039, 0xF003F),
        ObjectKind.Service => new(0x2008D, 0x20002, 0x20170, 0xF01FF),
        _ => new(0x20094, 0x20028, 0x20004, 0xF01FF),
    };

    private static readonly (uint Bit, string Name)[] Standard =
    [
        (0x10000, "DELETE"), (0x20000, "READ_CONTROL"), (0x40000, "WRITE_DAC"),
        (0x80000, "WRITE_OWNER"), (0x100000, "SYNCHRONIZE"), (0x1000000, "ACCESS_SYSTEM_SECURITY"),
        (0x2000000, "MAXIMUM_ALLOWED"), (0x10000000, "GENERIC_ALL"), (0x20000000, "GENERIC_EXECUTE"),
        (0x40000000, "GENERIC_WRITE"), (0x80000000, "GENERIC_READ"),
    ];

    private static readonly (uint Bit, string Name)[] FileRights =
    [
        (0x1, "READ_DATA"), (0x2, "WRITE_DATA"), (0x4, "APPEND_DATA"), (0x8, "READ_EA"),
        (0x10, "WRITE_EA"), (0x20, "EXECUTE"), (0x40, "DELETE_CHILD"), (0x80, "READ_ATTRIBUTES"),
        (0x100, "WRITE_ATTRIBUTES"),
    ];

    private static readonly (uint Bit, string Name)[] DirectoryRights =
    [
        (0x1, "LIST_DIRECTORY"), (0x2, "ADD_FILE"), (0x4, "ADD_SUBDIRECTORY"), (0x8, "READ_EA"),
        (0x10, "WRITE_EA"), (0x20, "TRAVERSE"), (0x40, "DELETE_CHILD"), (0x80, "READ_ATTRIBUTES"),
        (0x100, "WRITE_ATTRIBUTES"),
    ];

    private static readonly (uint Bit, string Name)[] KeyRights =
    [
        (0x1, "QUERY_VALUE"), (0x2, "SET_VALUE"), (0x4, "CREATE_SUB_KEY"), (0x8, "ENUMERATE_SUB_KEYS"),
        (0x10, "NOTIFY"), (0x20, "CREATE_LINK"), (0x100, "WOW64_64KEY"), (0x200, "WOW64_32KEY"),
    ];

    private static readonly (uint Bit, string Name)[] ServiceRights =
    [
        (0x1, "QUERY_CONFIG"), (0x2, "CHANGE_CONFIG"), (0x4, "QUERY_STATUS"), (0x8, "ENUMERATE_DEPENDENTS"),
        (0x10, "START"), (0x20, "STOP"), (0x40, "PAUSE_CONTINUE"), (0x80, "INTERROGATE"),
        (0x100, "USER_DEFINED_CONTROL"),
    ];

    private static readonly (uint Bit, string Name)[] DsRights =
    [
        (0x1, "CREATE_CHILD"), (0x2, "DELETE_CHILD"), (0x4, "LIST_CHILDREN"), (0x8, "SELF_WRITE"),
        (0x10, "READ_PROPERTY"), (0x20, "WRITE_PROPERTY"), (0x40, "DELETE_TREE"), (0x80, "LIST_OBJECT"),
        (0x100, "CONTROL_ACCESS"),
    ];

    /// <summary>The rights in a mask by this object type's names; a mask equal to GenericAll reads as FULL_CONTROL.</summary>
    public static IReadOnlyList<string> Names(ObjectKind kind, uint mask)
    {
        if (mask != 0 && mask == MappingOf(kind).All)
        {
            return ["FULL_CONTROL"];
        }
        var specific = kind switch
        {
            ObjectKind.File => FileRights,
            ObjectKind.Directory => DirectoryRights,
            ObjectKind.RegistryKey => KeyRights,
            ObjectKind.Service => ServiceRights,
            _ => DsRights,
        };
        var names = new List<string>();
        var rest = mask;
        foreach (var (bit, name) in specific.Concat(Standard))
        {
            if ((mask & bit) != 0)
            {
                names.Add(name);
                rest &= ~bit;
            }
        }
        if (rest != 0)
        {
            names.Add("0x" + rest.ToString("x", System.Globalization.CultureInfo.InvariantCulture));
        }
        return names;
    }
}
