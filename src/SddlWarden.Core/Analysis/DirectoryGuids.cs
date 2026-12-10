namespace SddlWarden.Analysis;

/// <summary>Schema GUIDs the rules and the access table name (MS-ADTS 5.1.3.2 and the AD schema).</summary>
public static class DirectoryGuids
{
    public static readonly Guid GetChanges = new("1131f6aa-9c07-11d1-f79f-00c04fc2dcd2");
    public static readonly Guid GetChangesAll = new("1131f6ad-9c07-11d1-f79f-00c04fc2dcd2");
    public static readonly Guid ForceChangePassword = new("00299570-246d-11d0-a768-00aa006e0529");
    public static readonly Guid Member = new("bf9679c0-0de6-11d0-a285-00aa003049e2");

    private static readonly Dictionary<Guid, string> Known = new()
    {
        [GetChanges] = "DS-Replication-Get-Changes",
        [GetChangesAll] = "DS-Replication-Get-Changes-All",
        [new("89e95b76-444d-4c62-991a-0facbeda640c")] = "DS-Replication-Get-Changes-In-Filtered-Set",
        [ForceChangePassword] = "User-Force-Change-Password",
        [new("ab721a53-1e2f-11d0-9819-00aa0040529b")] = "User-Change-Password",
        [Member] = "member",
        [new("f3a64788-5306-11d1-a9c5-0000f80367c1")] = "servicePrincipalName",
        [new("72e39547-7b18-11d1-adef-00c04fd8d5cd")] = "Validated-DNS-Host-Name",
        [new("5b47d60f-6090-40b2-9f37-2a4de88f3063")] = "msDS-KeyCredentialLink",
        [new("3f78c3e5-f79a-46bd-a0b8-9d18116ddc79")] = "msDS-AllowedToActOnBehalfOfOtherIdentity",
        [new("4c164200-20c0-11d0-a768-00aa006e0529")] = "User-Account-Restrictions",
        [new("e48d0154-bcf8-11d1-8702-00c04fb96050")] = "Public-Information",
        [new("77b5b886-944a-11d1-aebd-0000f80367c1")] = "Personal-Information",
        [new("f30e3bbe-9ff0-11d1-b603-0000f80367c1")] = "gPLink",
        [new("bf967aba-0de6-11d0-a285-00aa003049e2")] = "user",
        [new("bf967a9c-0de6-11d0-a285-00aa003049e2")] = "group",
        [new("bf967a86-0de6-11d0-a285-00aa003049e2")] = "computer",
    };

    public static string Describe(Guid id) => Known.TryGetValue(id, out var name) ? name : id.ToString();
}
