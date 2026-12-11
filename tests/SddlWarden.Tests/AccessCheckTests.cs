using SddlWarden.Access;
using SddlWarden.Sddl;

namespace SddlWarden.Tests;

/// <summary>
/// Hand cases for the access check, each one a behaviour the oracle confirmed against
/// AuthzAccessCheck or AccessCheck on Windows, kept here so that they run on every platform.
/// </summary>
public class AccessCheckTests
{
    private static readonly Sid User = Sid.Parse("S-1-5-21-1000-2000-3000-1105");

    private static uint Check(string sddl, params Sid[] sids) =>
        AccessCheck.MaximumAllowed(SddlParser.Parse(sddl), AccessToken.Of(sids));

    [Theory]
    [InlineData("O:BAD:(A;;0x3;;;WD)(D;;0x1;;;WD)", 0x3u)]
    [InlineData("O:BAD:(D;;0x1;;;WD)(A;;0x3;;;WD)", 0x2u)]
    [InlineData("O:BAD:(A;IO;0x3;;;WD)", 0u)]
    [InlineData("O:BAD:(A;OICI;0x3;;;WD)", 0x3u)]
    [InlineData("O:BAD:(A;;0x3;;;BU)", 0u)]
    [InlineData("O:BAD:(A;;GA;;;WD)", 0x10000000u)]
    [InlineData("O:BAD:", 0u)]
    [InlineData("O:BAD:(OA;;0x3;bf9679c0-0de6-11d0-a285-00aa003049e2;;WD)", 0u)]
    [InlineData("O:BAD:(OA;;0x3;;bf9679c0-0de6-11d0-a285-00aa003049e2;WD)", 0x3u)]
    [InlineData("O:BAD:(A;;0x3;;;PS)", 0u)]
    [InlineData("O:BAD:(D;;0x1;;;WD)(D;;0x1;;;WD)(A;;0x3;;;WD)", 0x2u)]
    public void Reads_ACEs_in_order_and_skips_what_does_not_apply(string sddl, uint expected)
    {
        Assert.Equal(expected, Check(sddl, WellKnownSids.Everyone));
    }

    [Fact]
    public void NULL_and_absent_DACLs_grant_everything_the_type_has()
    {
        Assert.Equal(AccessCheck.AllStandardAndSpecific, Check("O:BAD:NO_ACCESS_CONTROL", User));
        Assert.Equal(AccessCheck.AllStandardAndSpecific, Check("O:BA", User));
        Assert.Equal(0xF003Fu, AccessCheck.MaximumAllowed(SddlParser.Parse("O:BA"), AccessToken.Of(User), 0xF003F));
    }

    [Fact]
    public void The_owner_holds_READ_CONTROL_and_WRITE_DAC_unless_OWNER_RIGHTS_says_otherwise()
    {
        Assert.Equal(0x60000u, Check("O:S-1-5-21-1000-2000-3000-1105D:", User));
        Assert.Equal(0x1u, Check("O:S-1-5-21-1000-2000-3000-1105D:(A;;0x1;;;OW)", User));
        Assert.Equal(0u, Check("O:S-1-5-21-1000-2000-3000-1105D:(OA;;0x1;bf9679c0-0de6-11d0-a285-00aa003049e2;;OW)", User));
        Assert.Equal(0x60000u, Check("O:S-1-5-21-1000-2000-3000-1105D:(A;IO;0x1;;;OW)", User));
        Assert.Equal(0x1u, Check("O:S-1-5-21-1000-2000-3000-1105D:(D;;0x40000;;;OW)(A;;0x1;;;WD)", User, WellKnownSids.Everyone));
    }

    [Fact]
    public void A_deny_only_SID_matches_denies_and_not_allows()
    {
        var sd = SddlParser.Parse("O:SYD:(D;;0x1;;;BA)(A;;0x7;;;BA)(A;;0x3;;;WD)");
        var filtered = new AccessToken(new HashSet<Sid> { WellKnownSids.Everyone }, new HashSet<Sid> { WellKnownSids.Administrators });
        Assert.Equal(0x2u, AccessCheck.MaximumAllowed(sd, filtered));
        var ownerDenyOnly = SddlParser.Parse("O:BAD:(A;;0x1;;;OW)");
        Assert.Equal(0u, AccessCheck.MaximumAllowed(ownerDenyOnly, filtered));
    }

    [Fact]
    public void SELF_stands_for_the_object_SID_when_there_is_one()
    {
        var sd = SddlParser.Parse("O:BAD:(A;;0x5;;;PS)");
        Assert.Equal(0x5u, AccessCheck.MaximumAllowed(sd, new AccessToken(new HashSet<Sid> { User }, new HashSet<Sid>(), User)));
        Assert.Equal(0u, AccessCheck.MaximumAllowed(sd, new AccessToken(new HashSet<Sid> { User }, new HashSet<Sid>(), WellKnownSids.Everyone)));
    }

    private static readonly Guid Set = new("4c164200-20c0-11d0-a768-00aa006e0529");
    private static readonly Guid PropA = new("bf9679c0-0de6-11d0-a285-00aa003049e2");
    private static readonly Guid PropB = new("00299570-246d-11d0-a768-00aa006e0529");
    private static readonly Guid Root = new("bf967aba-0de6-11d0-a285-00aa003049e2");

    private static uint[] Typed(string dacl) =>
        AccessCheck.MaximumAllowed(SddlParser.Parse("O:BAD:" + dacl), AccessToken.Of(WellKnownSids.Everyone),
            [new(0, Root), new(1, Set), new(2, PropA), new(2, PropB)]);

    [Fact]
    public void A_grant_on_a_property_set_reaches_its_properties()
    {
        Assert.Equal([0x10u, 0x10u, 0x10u, 0x10u], Typed($"(OA;;RP;{Set};;WD)"));
    }

    [Fact]
    public void A_parent_holds_what_all_its_children_hold()
    {
        Assert.Equal([0x10u, 0x10u, 0x10u, 0x10u], Typed($"(OA;;RP;{PropA};;WD)(OA;;RP;{PropB};;WD)"));
        Assert.Equal([0u, 0u, 0x10u, 0u], Typed($"(OA;;RP;{PropA};;WD)"));
    }

    [Fact]
    public void A_deny_on_a_property_reaches_the_set_above_it_but_not_its_siblings()
    {
        Assert.Equal([0u, 0u, 0u, 0x10u], Typed($"(OD;;RP;{PropA};;WD)(OA;;RP;{Set};;WD)"));
    }

    [Fact]
    public void A_deny_on_a_property_reaches_the_root_and_only_the_rights_it_names()
    {
        Assert.Equal([0x20u, 0x20u, 0x20u, 0x30u], Typed($"(OD;;RP;{PropA};;WD)(A;;RPWP;;;WD)"));
    }

    [Fact]
    public void An_object_ACE_for_the_root_type_applies_to_the_root_and_below()
    {
        Assert.Equal([0x10u, 0x10u, 0x10u, 0x10u], Typed($"(OA;;RP;{Root};;WD)"));
    }

    [Fact]
    public void Null_arguments_are_refused()
    {
        var sd = SddlParser.Parse("O:BA");
        Assert.Throws<ArgumentNullException>(() => AccessCheck.MaximumAllowed(null!, AccessToken.Of()));
        Assert.Throws<ArgumentNullException>(() => AccessCheck.MaximumAllowed(sd, null!));
        Assert.Throws<ArgumentNullException>(() => AccessCheck.MaximumAllowed(sd, AccessToken.Of(), (IReadOnlyList<ObjectTypeNode>)null!));
        Assert.Throws<ArgumentNullException>(() => Assignment.Apply(null!, ObjectKind.File));
    }

    [Fact]
    public void An_object_ACE_without_an_object_type_applies_to_the_whole_object()
    {
        Assert.Equal([0x10u, 0x10u, 0x10u, 0x10u], Typed($"(OA;;RP;;{Root};WD)"));
    }

    [Fact]
    public void Assignment_maps_generic_rights_trims_and_drops_repeats_per_type()
    {
        var sd = SddlParser.Parse("O:BAD:(A;;GA;;;WD)(A;;GA;;;WD)(A;OICIIO;GA;;;CO)(D;;GW;;;BG)");
        Assert.Equal("D:(A;;FA;;;WD)(A;OICIIO;GA;;;CO)(D;;FW;;;BG)", Dacl(Assignment.Apply(sd, ObjectKind.File)));
        Assert.Equal("D:(A;;KA;;;WD)(A;;KA;;;WD)(A;OICIIO;GA;;;CO)(D;;KW;;;BG)", Dacl(Assignment.Apply(sd, ObjectKind.RegistryKey)));
        Assert.Equal("D:(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;WD)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;WD)(A;OICIIO;GA;;;CO)(D;;DCRC;;;BG)",
            Dacl(Assignment.Apply(sd, ObjectKind.Service)));
        var trimmed = SddlParser.Parse("O:BAD:(A;;0x1F01FF;;;WD)");
        Assert.Equal("D:(A;;KA;;;WD)", Dacl(Assignment.Apply(trimmed, ObjectKind.RegistryKey)));
        Assert.Equal("D:(A;;FA;;;WD)", Dacl(Assignment.Apply(SddlParser.Parse("O:BAD:(A;;0x1F03FF;;;WD)"), ObjectKind.File)));
        Assert.Equal("D:(A;;FA;;;WD)", Dacl(Assignment.Apply(SddlParser.Parse("O:BAD:(A;;0x1F01FF;;;WD)"), ObjectKind.Service)));
        var nul = SddlParser.Parse("O:BAD:NO_ACCESS_CONTROL");
        Assert.Same(nul, Assignment.Apply(nul, ObjectKind.File));
    }

    private static string Dacl(SecurityDescriptor sd) => SddlWriter.Write(sd with { Owner = null });

    [Theory]
    [InlineData(ObjectKind.File, 0x80000000u, 0x120089u)]
    [InlineData(ObjectKind.File, 0x40000000u, 0x120116u)]
    [InlineData(ObjectKind.File, 0x20000000u, 0x1200A0u)]
    [InlineData(ObjectKind.RegistryKey, 0x20000000u, 0x20039u)]
    [InlineData(ObjectKind.Service, 0x80000000u, 0x2008Du)]
    [InlineData(ObjectKind.DirectoryObject, 0x40000000u, 0x20028u)]
    [InlineData(ObjectKind.DirectoryObject, 0x10000001u, 0xF01FFu)]
    [InlineData(ObjectKind.File, 0xC0000000u, 0x12019Fu)]
    [InlineData(ObjectKind.File, 0x80000001u, 0x120089u)]
    [InlineData(ObjectKind.RegistryKey, 0xA0000000u, 0x20039u)]
    [InlineData(ObjectKind.Service, 0x60000000u, 0x20172u)]
    public void Generic_mappings_are_the_types_own(ObjectKind kind, uint generic, uint mapped)
    {
        Assert.Equal(mapped, ObjectKinds.MappingOf(kind).Map(generic));
    }

    [Fact]
    public void Right_names_follow_the_type()
    {
        Assert.Equal(["FULL_CONTROL"], ObjectKinds.Names(ObjectKind.File, 0x1F01FF));
        Assert.Equal(["LIST_DIRECTORY", "TRAVERSE"], ObjectKinds.Names(ObjectKind.Directory, 0x21));
        Assert.Equal(["SET_VALUE", "DELETE"], ObjectKinds.Names(ObjectKind.RegistryKey, 0x10002));
        Assert.Equal(["CHANGE_CONFIG", "0x8000000"], ObjectKinds.Names(ObjectKind.Service, 0x8000002));
        Assert.Equal(["CONTROL_ACCESS", "GENERIC_ALL"], ObjectKinds.Names(ObjectKind.DirectoryObject, 0x10000100));
        Assert.Empty(ObjectKinds.Names(ObjectKind.File, 0));
    }

    [Fact]
    public void Every_right_has_its_name()
    {
        Assert.Equal(["READ_DATA", "WRITE_DATA", "APPEND_DATA", "READ_EA", "WRITE_EA", "EXECUTE", "DELETE_CHILD", "READ_ATTRIBUTES", "WRITE_ATTRIBUTES"], ObjectKinds.Names(ObjectKind.File, 0x1FF));
        Assert.Equal(["LIST_DIRECTORY", "ADD_FILE", "ADD_SUBDIRECTORY", "READ_EA", "WRITE_EA", "TRAVERSE", "DELETE_CHILD", "READ_ATTRIBUTES", "WRITE_ATTRIBUTES"], ObjectKinds.Names(ObjectKind.Directory, 0x1FF));
        Assert.Equal(["QUERY_VALUE", "SET_VALUE", "CREATE_SUB_KEY", "ENUMERATE_SUB_KEYS", "NOTIFY", "CREATE_LINK", "WOW64_64KEY", "WOW64_32KEY"], ObjectKinds.Names(ObjectKind.RegistryKey, 0x33F));
        Assert.Equal(["QUERY_CONFIG", "CHANGE_CONFIG", "QUERY_STATUS", "ENUMERATE_DEPENDENTS", "START", "STOP", "PAUSE_CONTINUE", "INTERROGATE", "USER_DEFINED_CONTROL"], ObjectKinds.Names(ObjectKind.Service, 0x1FF));
        Assert.Equal(["CREATE_CHILD", "DELETE_CHILD", "LIST_CHILDREN", "SELF_WRITE", "READ_PROPERTY", "WRITE_PROPERTY", "DELETE_TREE", "LIST_OBJECT", "CONTROL_ACCESS"], ObjectKinds.Names(ObjectKind.DirectoryObject, 0x1FF));
        Assert.Equal(["DELETE", "READ_CONTROL", "WRITE_DAC", "WRITE_OWNER", "SYNCHRONIZE", "ACCESS_SYSTEM_SECURITY", "MAXIMUM_ALLOWED", "GENERIC_ALL", "GENERIC_EXECUTE", "GENERIC_WRITE", "GENERIC_READ"], ObjectKinds.Names(ObjectKind.File, 0xF31F0000));
    }
}
