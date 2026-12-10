using SddlWarden.Access;
using SddlWarden.Analysis;
using SddlWarden.Sddl;

namespace SddlWarden.Tests;

public class AnalyzerTests
{
    private static readonly SddlOptions Domain = new() { DomainSid = Sid.Parse("S-1-5-21-1000-2000-3000") };

    private static Report Run(string sddl, ObjectKind kind = ObjectKind.File, string? cls = null, string? name = null) =>
        Analyzer.Analyze(SddlParser.Parse(sddl, Domain), new Target(kind, cls, null, name), Domain);

    private static string[] Ids(Report r) => r.Findings.Select(f => f.Rule.Id).ToArray();

    [Theory]
    [InlineData("O:BAD:(A;;FA;;;BA)(A;;FA;;;SY)(A;;FR;;;BU)", ObjectKind.File, "")]
    [InlineData("O:BAD:NO_ACCESS_CONTROL", ObjectKind.File, "SW101")]
    [InlineData("O:BAD:", ObjectKind.File, "SW112")]
    [InlineData("O:BAD:(A;OICIIO;GA;;;CO)", ObjectKind.Directory, "SW112")]
    [InlineData("O:BAD:(A;;GA;;;WD)", ObjectKind.File, "SW102 SW103")]
    [InlineData("O:BAD:(A;;WD;;;AU)", ObjectKind.File, "SW102")]
    [InlineData("O:BAD:(A;;GW;;;BU)", ObjectKind.File, "SW103")]
    [InlineData("O:BAD:(A;;GW;;;BU)", ObjectKind.RegistryKey, "SW103")]
    [InlineData("O:BAD:(A;;GR;;;BU)", ObjectKind.RegistryKey, "")]
    [InlineData("O:BUD:(A;;FR;;;BU)", ObjectKind.File, "SW102")]
    [InlineData("O:SYD:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCLCSWLOCRRC;;;IU)", ObjectKind.Service, "")]
    [InlineData("O:SYD:(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;DCRPWP;;;AU)", ObjectKind.Service, "SW104")]
    [InlineData("O:SYD:(A;;WD;;;S-1-5-21-1000-2000-3000-1105)", ObjectKind.Service, "SW104")]
    [InlineData("O:SYD:(A;;WD;;;S-1-5-21-1000-2000-3000-1105)", ObjectKind.File, "")]
    [InlineData("O:BAD:(A;;FA;;;BA)(D;;FA;;;BA)", ObjectKind.File, "SW109")]
    [InlineData("O:BAD:(A;;FR;;;WD)(D;;FR;;;BU)", ObjectKind.File, "SW109 SW110")]
    [InlineData("O:BAD:(A;;FR;;;WD)(A;;FR;;;BU)", ObjectKind.File, "SW111")]
    [InlineData("O:BAD:(A;;FR;;;WD)(A;;FR;;;AN)", ObjectKind.File, "")]
    [InlineData("O:BAD:(A;;FR;;;CO)", ObjectKind.File, "SW111")]
    [InlineData("O:BAD:(D;;FR;;;CO)(A;;FR;;;BA)", ObjectKind.File, "SW110")]
    [InlineData("O:BAD:(A;;0x0;;;BA)", ObjectKind.File, "SW111")]
    [InlineData("O:BAD:(A;;RCWD;;;BA)", ObjectKind.File, "SW111")]
    [InlineData("O:BAD:(A;;FR;;;OW)", ObjectKind.File, "")]
    [InlineData("O:BAD:(A;;RCWD;;;OW)(A;;RCWD;;;BA)", ObjectKind.File, "SW111")]
    [InlineData("O:BAD:(A;ID;FA;;;BA)(D;;FA;;;S-1-5-21-1000-2000-3000-1105)", ObjectKind.File, "SW109")]
    public void Rules_fire_where_they_should(string sddl, ObjectKind kind, string expected)
    {
        var ids = Ids(Run(sddl, kind));
        Assert.Equal(expected, string.Join(" ", ids.Distinct()));
    }

    [Fact]
    public void A_harmless_order_inversion_is_low_and_a_harmful_one_medium()
    {
        var harmless = Run("O:BAD:(A;;FR;;;BA)(D;;WDWO;;;S-1-5-21-1000-2000-3000-1105)").Findings.Single();
        Assert.Equal(Severity.Low, harmless.Severity);

        var harmful = Run("O:BAD:(A;;FA;;;BU)(D;;FW;;;S-1-5-21-1000-2000-3000-1105)").Findings.Single(f => f.Rule.Id == "SW109");
        Assert.Equal(Severity.Medium, harmful.Severity);
        Assert.Equal(2, harmful.AceIndex);
        Assert.Contains("gets", harmful.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void An_inherited_deny_before_an_explicit_allow_is_refused_as_written()
    {
        var f = Run("O:BAD:(D;ID;FW;;;BU)(A;;FA;;;S-1-5-21-1000-2000-3000-1105)").Findings.Single(x => x.Rule.Id == "SW109");
        Assert.Equal(Severity.Medium, f.Severity);
        Assert.Contains("is refused", f.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void A_deny_for_a_privileged_group_after_its_own_allow_still_counts_under_UAC()
    {
        Assert.DoesNotContain("SW110", Ids(Run("O:SYD:(A;;FR;;;BA)(D;;FR;;;BA)")));
        Assert.Contains("SW110", Ids(Run("O:SYD:(A;;FR;;;BU)(D;;FR;;;BU)")));
    }

    [Fact]
    public void Implied_groups_are_reported_once_on_the_group_that_holds_the_right()
    {
        var r = Run("O:BAD:(A;;GA;;;WD)(A;;FR;;;BU)(A;;FR;;;AU)");
        Assert.All(r.Findings.Where(f => f.Rule.Id is "SW102" or "SW103"), f => Assert.Equal(WellKnownSids.Everyone, f.Principal));
    }

    [Fact]
    public void DCSync_needs_both_replication_rights()
    {
        const string one = "(OA;;CR;1131f6aa-9c07-11d1-f79f-00c04fc2dcd2;;S-1-5-21-1000-2000-3000-1105)";
        const string two = "(OA;;CR;1131f6ad-9c07-11d1-f79f-00c04fc2dcd2;;S-1-5-21-1000-2000-3000-1105)";
        Assert.DoesNotContain("SW105", Ids(Run("O:DAD:" + one, ObjectKind.DirectoryObject)));
        var both = Run("O:DAD:" + one + two, ObjectKind.DirectoryObject, "domainDNS");
        Assert.Equal(Severity.Critical, both.Findings.Single(f => f.Rule.Id == "SW105").Severity);
        Assert.Contains("SW105", Ids(Run("O:DAD:(A;;CR;;;S-1-5-21-1000-2000-3000-1105)", ObjectKind.DirectoryObject)));
        Assert.DoesNotContain("SW105", Ids(Run("O:DAD:(A;;CR;;;S-1-5-21-1000-2000-3000-1105)", ObjectKind.DirectoryObject, "user")));
        Assert.DoesNotContain("SW105", Ids(Run("O:DAD:" + one + two.Replace("S-1-5-21-1000-2000-3000-1105", "DD", StringComparison.Ordinal), ObjectKind.DirectoryObject)));
        Assert.DoesNotContain("SW105", Ids(Run("O:DAD:(OD;;CR;1131f6ad-9c07-11d1-f79f-00c04fc2dcd2;;WD)" + one + two, ObjectKind.DirectoryObject)));
    }

    [Fact]
    public void Password_reset_and_membership_follow_the_object_class()
    {
        const string reset = "O:DAD:(OA;;CR;00299570-246d-11d0-a768-00aa006e0529;;S-1-5-21-1000-2000-3000-1105)";
        Assert.Contains("SW106", Ids(Run(reset, ObjectKind.DirectoryObject, "user")));
        Assert.DoesNotContain("SW106", Ids(Run(reset, ObjectKind.DirectoryObject, "group")));

        const string member = "O:DAD:(OA;;WP;bf9679c0-0de6-11d0-a285-00aa003049e2;;S-1-5-21-1000-2000-3000-1105)";
        Assert.Equal(Severity.High, Run(member, ObjectKind.DirectoryObject, "group").Findings.Single(f => f.Rule.Id == "SW107").Severity);
        Assert.Equal(Severity.Critical, Run(member, ObjectKind.DirectoryObject, "group", "CN=Domain Admins,CN=Users,DC=example,DC=org").Findings.Single(f => f.Rule.Id == "SW107").Severity);
        var self = Run("O:DAD:(OA;;SW;bf9679c0-0de6-11d0-a285-00aa003049e2;;AU)", ObjectKind.DirectoryObject, "group").Findings.Single(f => f.Rule.Id == "SW107");
        Assert.Contains("add itself", self.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void Delegated_control_of_a_directory_object_is_medium()
    {
        var r = Run("O:DAD:(A;;RCWD;;;S-1-5-21-1000-2000-3000-1105)", ObjectKind.DirectoryObject, "organizationalUnit");
        Assert.Equal(Severity.Medium, r.Findings.Single(f => f.Rule.Id == "SW108").Severity);
    }

    [Fact]
    public void The_access_table_lists_owner_and_named_principals_with_implied_groups()
    {
        var r = Run("O:BAD:(A;;FR;;;WD)(A;;FW;;;BU)(A;;FA;;;BA)");
        Assert.Equal(["BA (BUILTIN\\Administrators)", "WD (Everyone)", "BU (BUILTIN\\Users)"], r.Access.Select(a => a.Display));
        Assert.Equal(0x1F01FFu, r.Access[0].Rights);
        Assert.Equal(0x120089u, r.Access[1].Rights);
        Assert.Equal(0x120089u | 0x120116u, r.Access[2].Rights);
        Assert.Equal(["FULL_CONTROL"], r.Access[0].Names);
    }

    [Fact]
    public void The_access_table_names_rights_held_only_on_a_property()
    {
        var r = Run("O:DAD:(OA;;WP;bf9679c0-0de6-11d0-a285-00aa003049e2;;AU)", ObjectKind.DirectoryObject);
        var au = r.Access.Single(a => a.Principal == WellKnownSids.AuthenticatedUsers);
        Assert.Equal(0u, au.Rights);
        Assert.Equal(["WRITE_PROPERTY on member"], au.ObjectRights);
    }

    [Fact]
    public void Every_rule_has_a_unique_id_in_sequence()
    {
        Assert.Equal(Enumerable.Range(101, Rules.All.Count).Select(i => "SW" + i), Rules.All.Select(r => r.Id));
    }
}
