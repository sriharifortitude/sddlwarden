namespace SddlWarden.Access;

/// <summary>
/// What a DACL becomes when it is set on an object. Windows maps generic rights then, not when
/// it checks access: every ACE that applies to the object has its generic bits replaced by the
/// type's rights; inherit-only ACEs keep theirs for the children. Files and registry keys also
/// lose every bit outside the type's GenericAll (FILE_ALL_ACCESS set on a key is stored as
/// KEY_ALL_ACCESS), and files keep only the first of identical allow ACEs; these rules come from SetFileSecurityW and RegSetKeySecurity in the oracle.
/// The service control manager and Active Directory are assumed to map the same way, without
/// the trimming, which could not be checked here.
/// </summary>
public static class Assignment
{
    public static SecurityDescriptor Apply(SecurityDescriptor sd, ObjectKind kind)
    {
        ArgumentNullException.ThrowIfNull(sd);
        if (sd.Dacl is null || sd.Dacl.IsNull)
        {
            return sd;
        }
        var mapping = ObjectKinds.MappingOf(kind);
        var trim = kind is ObjectKind.File or ObjectKind.Directory or ObjectKind.RegistryKey ? mapping.All : uint.MaxValue;
        var aces = sd.Dacl.Aces
            .Select(a => a.IsInheritOnly ? a : a with { Mask = mapping.Map(a.Mask) & trim })
            .ToList();
        if (kind is ObjectKind.File or ObjectKind.Directory)
        {
            // NTFS drops an allow ACE identical to an earlier one (not a deny or an object ACE);
            // a repeat could not change access anyway.
            var seen = new HashSet<Ace>();
            aces = aces.Where(a => a.Type != AceType.AccessAllowed || seen.Add(a)).ToList();
        }
        return sd with { Dacl = sd.Dacl with { Aces = aces } };
    }
}
