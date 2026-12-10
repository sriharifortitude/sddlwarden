using System.Runtime.Versioning;
using SddlWarden.Access;
using SddlWarden.Sddl;
using SddlWarden.Testing;
using Xunit.Abstractions;
using static SddlWarden.Oracle.Oracle;

namespace SddlWarden.Oracle;

/// <summary>
/// sddlwarden's access check against two implementations in Windows: AuthzAccessCheck (user
/// mode, any set of SIDs, object type lists) and AccessCheck on this process's own token (the
/// kernel's SeAccessCheck). Both are asked for MAXIMUM_ALLOWED and must grant the same mask.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class AccessOracleTests(ITestOutputHelper output)
{
    private const string Self = "S-1-5-21-1000-2000-3000-1105";

    private static AccessToken TokenOf(List<string> enabled, List<string> denyOnly) =>
        new(enabled.Select(SidOf).ToHashSet(), denyOnly.Select(SidOf).ToHashSet(), Sid.Parse(Self));

    private static List<(byte[], bool)> AuthzGroups(List<string> enabled, List<string> denyOnly) =>
        [.. enabled.Select(s => (Native.SidBytes(s)!, false)), .. denyOnly.Select(s => (Native.SidBytes(s)!, true))];

    [WindowsFact]
    public void Granted_access_matches_AuthzAccessCheck()
    {
        using var authz = new Native.Authz();
        var failures = new List<string>();
        long decisions = 0;
        for (var seed = 0; seed < 4; seed++)
        {
            var gen = new AccessGen(seed);
            for (var i = 0; i < 25_000; i++)
            {
                var sddl = gen.Descriptor(objectAces: true);
                var (enabled, denyOnly) = gen.Token();
                var windows = authz.MaximumAllowed(sddl, AuthzGroups(enabled, denyOnly), Native.SidBytes(Self))[0];
                var ours = AccessCheck.MaximumAllowed(SddlParser.Parse(sddl), TokenOf(enabled, denyOnly)) & AccessCheck.AllStandardAndSpecific;
                decisions++;
                if (ours != windows && failures.Count < 20)
                {
                    failures.Add($"{sddl}\n   token {string.Join(',', enabled)} deny-only {string.Join(',', denyOnly)}: Windows 0x{windows:x}, sddlwarden 0x{ours:x}");
                }
            }
        }
        Report(output, $"AuthzAccessCheck: {N(decisions)} descriptors and tokens, granted masks identical in {N(decisions - failures.Count)}");
        Assert.True(failures.Count == 0, string.Join("\n", failures));
    }

    [WindowsFact]
    public void Granted_access_per_object_type_matches_AuthzAccessCheck()
    {
        using var authz = new Native.Authz();
        var failures = new List<string>();
        long descriptors = 0, nodes = 0;
        for (var seed = 10; seed < 14; seed++)
        {
            var gen = new AccessGen(seed);
            for (var i = 0; i < 25_000; i++)
            {
                var sddl = gen.Descriptor(objectAces: true);
                var (enabled, denyOnly) = gen.Token();
                var types = gen.ObjectTypes();
                var windows = authz.MaximumAllowed(sddl, AuthzGroups(enabled, denyOnly), Native.SidBytes(Self), types);
                var ours = AccessCheck.MaximumAllowed(SddlParser.Parse(sddl), TokenOf(enabled, denyOnly),
                    types.Select(t => new ObjectTypeNode(t.Level, t.Type)).ToList())
                    .Select(m => m & AccessCheck.AllStandardAndSpecific).ToArray();
                descriptors++;
                nodes += types.Count;
                if (!ours.SequenceEqual(windows) && failures.Count < 20)
                {
                    failures.Add($"{sddl}\n   types {string.Join(' ', types.Select(t => $"{t.Level}:{t.Type}"))}\n   Windows {string.Join(' ', windows.Select(w => w.ToString("x")))}\n   ours    {string.Join(' ', ours.Select(w => w.ToString("x")))}");
                }
            }
        }
        Report(output, $"AuthzAccessCheck with object type lists: {N(descriptors)} descriptors, {N(nodes)} per-node grants compared; failures: {failures.Count}");
        Assert.True(failures.Count == 0, string.Join("\n", failures));
    }

    [WindowsFact]
    public void Granted_access_matches_the_kernel_for_this_process_token()
    {
        using var token = new Native.ProcessToken();
        var (user, groups) = token.Identity();
        var enabled = new List<string> { user };
        var denyOnly = new List<string>();
        foreach (var (sid, attributes) in groups)
        {
            if ((attributes & 0x20) != 0)
            {
                continue; // the integrity level, which AccessCheck reads from the label, not as a group
            }
            if ((attributes & Native.SeGroupUseForDenyOnly) != 0)
            {
                denyOnly.Add(sid);
            }
            else if ((attributes & Native.SeGroupEnabled) != 0)
            {
                enabled.Add(sid);
            }
        }
        var ourToken = new AccessToken(enabled.Select(Sid.Parse).ToHashSet(), denyOnly.Select(Sid.Parse).ToHashSet());
        string[] pool = [.. enabled.Take(6), .. denyOnly.Take(2), "WD", "AU", "BA", "SY", "OW", "AN", "S-1-5-21-1000-2000-3000-1106"];
        var fileMapping = ObjectKinds.MappingOf(ObjectKind.File);
        var mapping = new Native.GenericMapping { Read = fileMapping.Read, Write = fileMapping.Write, Execute = fileMapping.Execute, All = fileMapping.All };

        var failures = new List<string>();
        long decisions = 0;
        var gen = new AccessGen(20, pool);
        for (var i = 0; i < 50_000; i++)
        {
            var sddl = gen.Descriptor(objectAces: false);
            var windows = token.MaximumAllowed(sddl, mapping);
            var ours = AccessCheck.MaximumAllowed(SddlParser.Parse(sddl), ourToken, fileMapping.All);
            decisions++;
            if (ours != windows && failures.Count < 10)
            {
                failures.Add($"descriptor #{i}: Windows 0x{windows:x}, sddlwarden 0x{ours:x}");
            }
        }
        Report(output, $"AccessCheck on this process's token ({enabled.Count} enabled SIDs, {denyOnly.Count} deny-only): {N(decisions)} descriptors, failures: {failures.Count}");
        Assert.True(failures.Count == 0, string.Join("\n", failures));
    }

    [WindowsFact]
    public void File_and_key_generic_mappings_are_the_kernels()
    {
        var kernel = Native.KernelObjectTypes();
        foreach (var (name, kind) in new[] { ("File", ObjectKind.File), ("Key", ObjectKind.RegistryKey) })
        {
            var k = kernel[name].Mapping;
            Assert.Equal(new GenericMapping(k.Read, k.Write, k.Execute, k.All), ObjectKinds.MappingOf(kind));
        }
        Report(output, "generic mappings: File and Key identical to the kernel's object types (NtQueryObject)");
    }

    [WindowsFact]
    public void Assigning_a_DACL_maps_generic_rights_as_Windows_stores_them()
    {
        var file = Path.GetTempFileName();
        using var key = new Native.ScratchKey();
        var failures = new List<string>();
        long assigned = 0;
        string[] pool = ["WD", "AU", "BU", "SY", "AN", "CO", "S-1-5-21-1000-2000-3000-1106"];
        var gen = new AccessGen(30, pool);
        try
        {
            for (var i = 0; i < 5_000; i++)
            {
                var sddl = gen.Descriptor(objectAces: true);
                var at = sddl.IndexOf("D:", StringComparison.Ordinal);
                if (at < 0)
                {
                    continue;
                }
                var dacl = sddl[at..];
                foreach (var (kind, stored) in new[]
                {
                    (ObjectKind.File, Native.AssignToFile(file, dacl)),
                    (ObjectKind.RegistryKey, key.Assign(dacl)),
                })
                {
                    var ours = SddlWriter.Write(Assignment.Apply(SddlParser.Parse(dacl), kind));
                    assigned++;
                    if (ours != stored && failures.Count < 20)
                    {
                        failures.Add($"{kind} {dacl}\n   Windows stored {stored}\n   sddlwarden     {ours}");
                    }
                }
            }
        }
        finally
        {
            File.Delete(file);
        }
        Report(output, $"assignment: {N(assigned)} DACLs set on a file and a registry key, stored form predicted exactly in {N(assigned - failures.Count)}");
        Assert.True(failures.Count == 0, string.Join("\n", failures));
    }
}
