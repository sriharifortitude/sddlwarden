using SddlWarden.Sddl;

namespace SddlWarden.Tests;

/// <summary>
/// Windows' answers for strings chosen by hand, recorded from
/// ConvertStringSecurityDescriptorToSecurityDescriptorW on Windows 11 so that they are checked on
/// every platform. A null expectation means Windows refuses the string.
/// </summary>
public class ParserTests
{
    public static TheoryData<string, string?> WindowsAnswers() => new()
    {
        { "O:BAG:SYD:(A;;GA;;;WD)", "O:BAG:SYD:(A;;GA;;;WD)" },
        { "G:SYO:BAD:(A;;GA;;;WD)", "O:BAG:SYD:(A;;GA;;;WD)" },
        { "D:(A;;GA;;;WD)O:BA", "O:BAD:(A;;GA;;;WD)" },
        { "O:BAO:SY", null },
        { "o:baD:(A;;GA;;;WD)", null },
        { "O:ba", "O:BA" },
        { "D:(a;;ga;;;wd)", "D:(A;;GA;;;WD)" },
        { " D:(A;;GA;;;WD) ", "D:(A;;GA;;;WD)" },
        { "D:(A ;;GA;;;WD)", null },
        { "D:(A;;GA ;;;WD)", null },
        { "D:(A;;GA;;; WD)", "D:(A;;GA;;;WD)" },
        { "D:(A;;GA;;;S-1-5-32-544 )", null },
        { "D:(A;;GA;;;BA  )", "D:(A;;GA;;;BA)" },
        { "D:(A;;GA;;;WD)x", "D:(A;;GA;;;WD)" },
        { "D:(A;;GA;;;WD)(A", "D:(A;;GA;;;WD)" },
        { "D:(A;;GA;;;WD)(A;;GA;;;BA", null },
        { "D:(A;;GA;;;WD)(A;;GA;", null },
        { "D:()", null },
        { "D:(((", "D:" },
        { "D:( (", null },
        { "D:A;;GA;;;WD)", "D:(A;;GA;;;WD)" },
        { "D:PA;;GA;;;WD)", "D:P(A;;GA;;;WD)" },
        { "D:(A;;GA;;;WD)((A;;GA;;;BA)", "D:(A;;GA;;;WD)(A;;GA;;;BA)" },
        { "D:(A;;GA;;;WD)(((A;;GA;;;BA)", null },
        { "D:ARPAI", "D:PARAI" },
        { "D:p", "D:P" },
        { "D:NO_ACCESS_CONTROL(A;;GA;;;WD)", null },
        { "D:PNO_ACCESS_CONTROL", "D:PNO_ACCESS_CONTROL" },
        { "D:x", null },
        { "O:S-1-0x5-32-544", "O:BA" },
        { "O:S-1-5-0x20-544", "O:BA" },
        { "O:S-1-5-32-0544", "O:BA" },
        { "O:S-0x1-5-32-544", "O:S-1-5-50-1348" },
        { "O:S-1-281474976710655-1", "O:S-1-0xFFFFFFFFFFFF-1" },
        { "O:S-1-281474976710656-1", null },
        { "O:S-1-4294967296-1", "O:S-1-0x100000000-1" },
        { "O:S-1-5-4294967296", "O:S-1-5-4294967295" },
        { "O:S-1-5-99999999999999999999", "O:S-1-5-4294967295" },
        { "O:S-1- 5-32-544", "O:BA" },
        { "O:S-1-+5-32-544", "O:BA" },
        { "O:S-1-5-+32-544", null },
        { "O:S-1--0-1", null },
        { "O:S-1-5", null },
        { "O:S-1-5-32-544-", null },
        { "O:S-1-5-32-544 G:SY", null },
        { "O:BA G:SY", "O:BAG:SY" },
        { "O:WDX", null },
        { "O:BG:SY", null },
        { "O:S-1-5-\uFF13\uFF12-544", "O:BA" },
        { "O:S-1-5-32-\u0665\u0664\u0664", null },
        { "G:S-1-15-2-D:P", "G:S-1-15-2-0D:P" },
        { "O:S-1-5-G:SY", null },
        { "O:S-2-5-1", null },
        { "O:S-1-5-1-2-3-4-5-6-7-8-9-10-11-12-13-14-15-16", null },
        { "D:(A;;1;;;WD)", "D:(A;;CC;;;WD)" },
        { "D:(A;;10;;;WD)", "D:(A;;DCSW;;;WD)" },
        { "D:(A;;010;;;WD)", "D:(A;;SW;;;WD)" },
        { "D:(A;;08;;;WD)", "D:(A;;SW;;;WD)" },
        { "D:(A;;1 2;;;WD)", "D:(A;;CCDC;;;WD)" },
        { "D:(A;;0x1 ;;;WD)", null },
        { "D:(A;;-1;;;WD)", "D:(A;;0xffffffff;;;WD)" },
        { "D:(A;;-4294967296;;;WD)", "D:(A;;CC;;;WD)" },
        { "D:(A;;0x100000000;;;WD)", "D:(A;;0xffffffff;;;WD)" },
        { "D:(A;;0x1FA;;;WD)", "D:(A;;DCSWRPWPDTLOCR;;;WD)" },
        { "D:(A;;1FA;;;WD)", "D:(A;;FA;;;WD)" },
        { "D:(A;;\uFF11;;;WD)", "D:(A;;CC;;;WD)" },
        { "D:(A;;\u0661;;;WD)", "D:(A;;CC;;;WD)" },
        { "D:(A;;\u30001;;;WD)", "D:(A;;CC;;;WD)" },
        { "D:(A;;\u00851;;;WD)", null },
        { "D:(A;;0x;;;WD)", null },
        { "D:(A;;0x1F01FF;;;WD)", "D:(A;;FA;;;WD)" },
        { "D:(A;;0x20019;;;WD)", "D:(A;;KR;;;WD)" },
        { "D:(A;;KX;;;WD)", "D:(A;;KR;;;WD)" },
        { "D:(A;;FAGA;;;WD)", "D:(A;;0x101f01ff;;;WD)" },
        { "D:(A;;0x100F003F;;;WD)", "D:(A;;CCDCLCSWRPWPSDRCWDWOGA;;;WD)" },
        { "D:(A;;0xF0000000;;;WD)", "D:(A;;GAGXGWGR;;;WD)" },
        { "D:(A;;0x100000;;;WD)", "D:(A;;0x100000;;;WD)" },
        { "D:(A;;NWNRNX;;;WD)", null },
        { "D:(A;IDIONPCIOI;GA;;;WD)", "D:(A;OICINPIOID;GA;;;WD)" },
        { "D:(A;OI ;GA;;;WD)", null },
        { "D:(A;OI  CI;GA;;;WD)", "D:(A;OICI;GA;;;WD)" },
        { "D:(A;SA;GA;;;WD)", null },
        { "D:(A;CR;GA;;;WD)", "D:(A;CR;GA;;;WD)" },
        { "D:(D;CR;GA;;;WD)", null },
        { "D:(OA;;GA;;;WD)", "D:(A;;GA;;;WD)" },
        { "S:(OU;SA;CR;;;WD)", "S:(AU;SA;CR;;;WD)" },
        { "D:(OA;;CR;1131F6AD-9C07-11D1-F79F-00C04FC2DCD2;;WD)", "D:(OA;;CR;1131f6ad-9c07-11d1-f79f-00c04fc2dcd2;;WD)" },
        { "D:(OA;;CR;{1131f6ad-9c07-11d1-f79f-00c04fc2dcd2};;WD)", null },
        { "D:(OA;;CR;1131f6ad-9c07-11d1-f79f-00c04fc2dcd2 ;;WD)", null },
        { "D:(A;;CR;1131f6ad-9c07-11d1-f79f-00c04fc2dcd2;;WD)", null },
        { "D:(AU;SA;GA;;;WD)", null },
        { "S:(A;;GA;;;WD)", null },
        { "S:(AU;SAOICIIOIDNP;GA;;;WD)", "S:(AU;OICINPIOIDSA;GA;;;WD)" },
        { "S:(ML;;0x7;;;HI)", "S:(ML;;NWNRNX;;;HI)" },
        { "S:(ML;;0x8;;;HI)", null },
        { "S:(ML;;NW;;;WD)", null },
        { "S:(ML;;NW;;;S-1-16-1234)", "S:(ML;;NW;;;S-1-16-1234)" },
        { "S:(AL;SA;GA;;;WD)", null },
        { "", "" },
        { "\t", null },
        { "D:PP(A;;GA;;;WD)", "D:P(A;;GA;;;WD)" },
        { "D:AIAI", "D:AI" },
        { "D:ARAR", "D:AR" },
        { "D:PAIP", "D:PAI" },
        { "D:(A;OIOI;GA;;;WD)", "D:(A;OI;GA;;;WD)" },
        { "D:(A;OICIOI;GA;;;WD)", "D:(A;OICI;GA;;;WD)" },
        { "D:(A;;RPRP;;;WD)", "D:(A;;RP;;;WD)" },
        { "D:(A;;GAGA;;;WD)", "D:(A;;GA;;;WD)" },
        { "D: (A;;GA;;;WD)", "D:(A;;GA;;;WD)" },
        { "D:P (A;;GA;;;WD)", "D:P(A;;GA;;;WD)" },
        { "D:P AI(A;;GA;;;WD)", "D:PAI(A;;GA;;;WD)" },
        { "D:NO_ACCESS_CONTROL ", "D:NO_ACCESS_CONTROL" },
        { "D:NO_ACCESS_CONTROL x", null },
        { "D: NO_ACCESS_CONTROL", "D:NO_ACCESS_CONTROL" },
        { "D:(A;; GA;;;WD)", "D:(A;;GA;;;WD)" },
        { "D:(A;;GA RP;;;WD)", "D:(A;;RPGA;;;WD)" },
        { "D:(A; OI;GA;;;WD)", "D:(A;OI;GA;;;WD)" },
        { "D:(A;OI CI;GA;;;WD)", "D:(A;OICI;GA;;;WD)" },
        { "D:(A;;GA; ;;WD)", "D:(A;;GA;;;WD)" },
        { "D:(A;;GA;;;WD) ", "D:(A;;GA;;;WD)" },
        { "D:(A;;GA;;;WD) (A;;GA;;;BA)", "D:(A;;GA;;;WD)(A;;GA;;;BA)" },
        { "D:(A;;GA;;;WD)( A;;GA;;;BA)", "D:(A;;GA;;;WD)(A;;GA;;;BA)" },
        { "D:( A;;GA;;;WD)", "D:(A;;GA;;;WD)" },
        { "D:(OA;;CR; 1131f6ad-9c07-11d1-f79f-00c04fc2dcd2;;WD)", "D:(OA;;CR;1131f6ad-9c07-11d1-f79f-00c04fc2dcd2;;WD)" },
        { "D:(OA;;CR;;  1131f6ad-9c07-11d1-f79f-00c04fc2dcd2;WD)", "D:(OA;;CR;;1131f6ad-9c07-11d1-f79f-00c04fc2dcd2;WD)" },
        { "D:(A", null },
        { "D:(A;;GA", null },
        { "D:(A;;GA;;;WD", null },
        { "D:(OA;;CR;1131f6ad-9c07-11d1-f79f-00c04fc2dcd2", null },
        { "D:(A;;GA;;;WD;x)", null },
        { "D:(A;;GA;;;WD;)", null },
        { "S:(AU;CR;GA;;;WD)", null },
        { "D:(A;;GX;1131f6ad-9c07-11d1-f79f-00c04fc2dcd2;;WD)", null },
        { "S:(ML;;NWNR;;;LW)", "S:(ML;;NWNR;;;LW)" },
        { "S:(ML;;GA;;;LW)", null },
        { "S:(ML;;NW;;;S-1-16)", null },
        { "D:(A;;GA;;;S-1-5-32-544)", "D:(A;;GA;;;BA)" },
        { "D:(A;;GA;;;S-1-5-32-544x)", null },
        { "O:S-1-5-32-544G:SY", "O:BAG:SY" },
        { "D:(A;;;;;WD)", "D:(A;;;;;WD)" },
        { "D:(A;;0;;;WD)", "D:(A;;;;;WD)" },
        { "O:", null },
        { "D:(A;;GA;;;)", null },
        { "Q:BA", null },
        { "O BA", null },
        { "O:BAD:(A;;GA;;;WD)G", "O:BAD:(A;;GA;;;WD)" },
        { "O:BAD:(A;;GA;;;WD)G:", null },
        { "D:(OA;;CR;1131f6ad-9c07-11d1-f79f-00c04fc2dcd;;WD)", null },
        { "D:(OA;;CR;1131f6ad-9c07-11d1-f79f-00c04fc2dcdz;;WD)", null },
        { "D:(OA;;CR;1131f6ad-9c07-11d1-f79f-00c04fc2dcd2  ;;WD)", null },
    };

    [Theory]
    [MemberData(nameof(WindowsAnswers))]
    public void Reads_SDDL_as_Windows_does(string input, string? expected)
    {
        string? actual;
        try
        {
            actual = SddlWriter.Write(SddlParser.Parse(input));
        }
        catch (SddlParseException)
        {
            actual = null;
        }
        Assert.Equal(expected, actual);
    }

    [Fact]
    public void An_ACL_over_64_KiB_is_refused_as_Windows_refuses_it()
    {
        var fits = "D:" + string.Concat(Enumerable.Repeat("(A;;GA;;;WD)", 3276));
        var over = "D:" + string.Concat(Enumerable.Repeat("(A;;GA;;;WD)", 3277));
        Assert.Equal(3276, SddlParser.Parse(fits).Dacl!.Aces.Count);
        Assert.Throws<SddlParseException>(() => SddlParser.Parse(over));
    }

    [Fact]
    public void Domain_aliases_stay_symbolic_unless_the_domain_is_given()
    {
        var symbolic = SddlParser.Parse("O:DAD:(A;;GA;;;EA)");
        Assert.Equal("DA", symbolic.Owner!.UnresolvedAlias);
        Assert.Equal("O:DAD:(A;;GA;;;EA)", SddlWriter.Write(symbolic));

        var options = new SddlOptions { DomainSid = Sid.Parse("S-1-5-21-1-2-3") };
        var resolved = SddlParser.Parse("O:DAD:(A;;GA;;;EA)", options);
        Assert.Equal("S-1-5-21-1-2-3-512", resolved.Owner!.ToString());
        Assert.Equal("O:DAD:(A;;GA;;;EA)", SddlWriter.Write(resolved, options));
        Assert.Equal("O:S-1-5-21-1-2-3-512D:(A;;GA;;;S-1-5-21-1-2-3-519)", SddlWriter.Write(resolved));

        Assert.Throws<SddlParseException>(() => SddlParser.Parse("O:DA", new SddlOptions { RejectUnresolvedAliases = true }));
    }

    [Fact]
    public void An_alias_newer_than_the_Windows_compared_with_reads_as_unknown()
    {
        Assert.Equal("S-1-5-32-586", SddlParser.Parse("O:AG").Owner!.ToString());
        var older = new SddlOptions { AliasesUnknown = new HashSet<string> { "AG" } };
        Assert.Throws<SddlParseException>(() => SddlParser.Parse("O:AG", older));
        Assert.Throws<SddlParseException>(() => SddlParser.Parse("D:(A;;GA;;;AG)", older));
        Assert.Equal("S-1-5-32-544", SddlParser.Parse("O:BA", older).Owner!.ToString());
    }

    [Fact]
    public void A_parse_error_says_where()
    {
        var e = Assert.Throws<SddlParseException>(() => SddlParser.Parse("O:BAD:(A;;ZZ;;;WD)"));
        Assert.Equal(10, e.Position);
    }
}
