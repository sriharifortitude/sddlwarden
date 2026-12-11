# sddlwarden

[![CI](https://github.com/sriharifortitude/sddlwarden/actions/workflows/ci.yml/badge.svg)](https://github.com/sriharifortitude/sddlwarden/actions/workflows/ci.yml)

Reads Windows security descriptors in SDDL, works out who can actually do what to the object with
the same access check Windows runs, and reports the grants that matter: a broad group that can
rewrite permissions, a non-administrator who can reconfigure a service, a delegation that amounts
to DCSync, an ACE order that changes the answer. Files, directories, registry keys, services and
Active Directory objects. C# on .NET 10, no dependencies beyond the runtime, MIT.

## What it is for

A security descriptor is short and dense, and reading it by eye goes wrong in predictable ways.
`(A;;GA;;;WD)` looks like full control for Everyone, but GENERIC_ALL means nothing to the access
check: Windows maps it to the object type's rights when the descriptor is set, so the same string
means different rights on a file, a key and a service. A deny ACE does not win because it is a
deny; it wins only if it comes before the allow, and a DACL written by a script rather than the
ACL editor is often in the wrong order. The owner can always read and rewrite the DACL unless an
OWNER RIGHTS ACE says otherwise. `D:NO_ACCESS_CONTROL` grants everyone everything; `D:` with
nothing after it grants no one anything. A deny for FILE_GENERIC_WRITE also denies SYNCHRONIZE
and READ_CONTROL, which breaks readers nobody meant to touch.

sddlwarden applies those rules, so the answer is the one Windows would give, and says which ACE
an answer comes from. It is meant for reviewing a hardening baseline before it ships, for the
`Get-Acl` and `sc.exe sdshow` output collected during an assessment, and for an AD export from
which someone needs to know who can reset whose password. The examples below are the files in
`testdata`:

<!-- demo:start -->
```
$ sddlwarden -f testdata/folders.txt
C:\Builds\drop  (file)
  O:BAG:SYD:PAI(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)(A;OICI;0x1301bf;;;AU)
  who can do what
    BA (BUILTIN\Administrators)            FULL_CONTROL
    SY (NT AUTHORITY\SYSTEM)               FULL_CONTROL
    AU (NT AUTHORITY\Authenticated Users)  READ_DATA, WRITE_DATA, APPEND_DATA, READ_EA, WRITE_EA, EXECUTE, READ_ATTRIBUTES, WRITE_ATTRIBUTES, DELETE, READ_CONTROL, SYNCHRONIZE
  findings
    high      SW103  Broad group can modify the object
                     AU (NT AUTHORITY\Authenticated Users) holds WRITE_DATA, APPEND_DATA, DELETE (ACE 3 (A;OICI;0x1301bf;;;AU)).

C:\Builds\tools  (file)
  O:BAG:SYD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)(D;OICI;FW;;;S-1-5-21-1000-2000-3000-1105)
  who can do what
    BA (BUILTIN\Administrators)   FULL_CONTROL
    SY (NT AUTHORITY\SYSTEM)      FULL_CONTROL
    BU (BUILTIN\Users)            READ_DATA, READ_EA, EXECUTE, READ_ATTRIBUTES, READ_CONTROL, SYNCHRONIZE
    S-1-5-21-1000-2000-3000-1105  nothing
  findings
    medium    SW109  ACEs out of canonical order
                     ACE 4 (D;OICI;FW;;;S-1-5-21-1000-2000-3000-1105) belongs before ACE 3 (A;OICI;0x1200a9;;;BU). A caller holding BU (BUILTIN\Users) and S-1-5-21-1000-2000-3000-1105 gets READ_CONTROL, SYNCHRONIZE as written, which canonical order would deny.

C:\Builds\public  (file)
  O:WDG:WDD:P(A;OICI;FR;;;WD)(A;OICI;FR;;;BU)
  who can do what
    WD (Everyone)       READ_DATA, READ_EA, READ_ATTRIBUTES, READ_CONTROL, WRITE_DAC, SYNCHRONIZE
    BU (BUILTIN\Users)  READ_DATA, READ_EA, READ_ATTRIBUTES, READ_CONTROL, WRITE_DAC, SYNCHRONIZE
  findings
    critical  SW102  Broad group can change permissions or take ownership
                     WD (Everyone) holds WRITE_DAC (as the owner); any member can grant themselves full control.
    low       SW111  ACE that grants nothing
                     ACE 2 (A;OICI;FR;;;BU): on this object, every right it grants was granted or denied earlier to a SID everyone it matches also holds.

3 descriptors, 4 findings: 1 critical, 1 high, 1 medium, 1 low

$ sddlwarden --type service -f testdata/services.txt
updater  (service)
  O:SYD:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCDCLCSWRPWPLORC;;;AU)
  who can do what
    SY (NT AUTHORITY\SYSTEM)               QUERY_CONFIG, CHANGE_CONFIG, QUERY_STATUS, ENUMERATE_DEPENDENTS, START, STOP, PAUSE_CONTINUE, INTERROGATE, USER_DEFINED_CONTROL, READ_CONTROL, WRITE_DAC
    BA (BUILTIN\Administrators)            FULL_CONTROL
    AU (NT AUTHORITY\Authenticated Users)  QUERY_CONFIG, CHANGE_CONFIG, QUERY_STATUS, ENUMERATE_DEPENDENTS, START, STOP, INTERROGATE, READ_CONTROL
  findings
    critical  SW104  Non-administrator can reconfigure a service
                     AU (NT AUTHORITY\Authenticated Users) holds CHANGE_CONFIG (ACE 3 (A;;CCDCLCSWRPWPLORC;;;AU)); it can point the service at its own binary.

printbridge  (service)
  O:SYD:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;RPWPCR;;;S-1-5-21-1000-2000-3000-1110)(A;;CCLCSWLOCRRC;;;IU)
  who can do what
    SY (NT AUTHORITY\SYSTEM)       QUERY_CONFIG, QUERY_STATUS, ENUMERATE_DEPENDENTS, START, STOP, PAUSE_CONTINUE, INTERROGATE, USER_DEFINED_CONTROL, READ_CONTROL, WRITE_DAC
    BA (BUILTIN\Administrators)    FULL_CONTROL
    S-1-5-21-1000-2000-3000-1110   START, STOP, USER_DEFINED_CONTROL
    IU (NT AUTHORITY\INTERACTIVE)  QUERY_CONFIG, QUERY_STATUS, ENUMERATE_DEPENDENTS, INTERROGATE, USER_DEFINED_CONTROL, READ_CONTROL

2 descriptors, 1 finding: 1 critical

$ sddlwarden --domain-sid S-1-5-21-1000-2000-3000 -f testdata/get-adobject.json
DC=example,DC=org  (ad, domainDNS)
  O:BAG:BAD:AI(OA;;CR;1131f6aa-9c07-11d1-f79f-00c04fc2dcd2;;DD)(OA;;CR;1131f6ad-9c07-11d1-f79f-00c04fc2dcd2;;DD)(OA;;CR;1131f6aa-9c07-11d1-f79f-00c04fc2dcd2;;BA)(OA;;CR;1131f6ad-9c07-11d1-f79f-00c04fc2dcd2;;BA)(OA;;CR;1131f6aa-9c07-11d1-f79f-00c04fc2dcd2;;S-1-5-21-1000-2000-3000-1120)(OA;;CR;1131f6ad-9c07-11d1-f79f-00c04fc2dcd2;;S-1-5-21-1000-2000-3000-1120)(A;;LCRPLORC;;;AU)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;SY)
  who can do what
    BA (BUILTIN\Administrators)            LIST_CHILDREN, READ_PROPERTY, LIST_OBJECT, READ_CONTROL, WRITE_DAC
                                           + CONTROL_ACCESS on DS-Replication-Get-Changes
                                           + CONTROL_ACCESS on DS-Replication-Get-Changes-All
    DD (Domain Controllers)                LIST_CHILDREN, READ_PROPERTY, LIST_OBJECT, READ_CONTROL
                                           + CONTROL_ACCESS on DS-Replication-Get-Changes
                                           + CONTROL_ACCESS on DS-Replication-Get-Changes-All
    S-1-5-21-1000-2000-3000-1120           LIST_CHILDREN, READ_PROPERTY, LIST_OBJECT, READ_CONTROL
                                           + CONTROL_ACCESS on DS-Replication-Get-Changes
                                           + CONTROL_ACCESS on DS-Replication-Get-Changes-All
    AU (NT AUTHORITY\Authenticated Users)  LIST_CHILDREN, READ_PROPERTY, LIST_OBJECT, READ_CONTROL
    SY (NT AUTHORITY\SYSTEM)               FULL_CONTROL
  findings
    critical  SW105  Non-administrator can replicate directory secrets (DCSync)
                     S-1-5-21-1000-2000-3000-1120 holds DS-Replication-Get-Changes and DS-Replication-Get-Changes-All (ACE 5 (OA;;CR;1131f6aa-9c07-11d1-f79f-00c04fc2dcd2;;S-1-5-21-1000-2000-3000-1120); ACE 6 (OA;;CR;1131f6ad-9c07-11d1-f79f-00c04fc2dcd2;;S-1-5-21-1000-2000-3000-1120)).

CN=Domain Admins,CN=Users,DC=example,DC=org  (ad, group)
  O:DAG:DAD:P(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;DA)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;SY)(A;;LCRPLORC;;;AU)(OA;;WP;bf9679c0-0de6-11d0-a285-00aa003049e2;;S-1-5-21-1000-2000-3000-1121)
  who can do what
    DA (Domain Admins)                     FULL_CONTROL
    SY (NT AUTHORITY\SYSTEM)               FULL_CONTROL
    AU (NT AUTHORITY\Authenticated Users)  LIST_CHILDREN, READ_PROPERTY, LIST_OBJECT, READ_CONTROL
    S-1-5-21-1000-2000-3000-1121           LIST_CHILDREN, READ_PROPERTY, LIST_OBJECT, READ_CONTROL
                                           + WRITE_PROPERTY on member
  findings
    critical  SW107  Non-administrator can change group membership
                     S-1-5-21-1000-2000-3000-1121 can write the member attribute of this privileged group (ACE 4 (OA;;WP;bf9679c0-0de6-11d0-a285-00aa003049e2;;S-1-5-21-1000-2000-3000-1121)).

CN=Build Service,OU=Service Accounts,DC=example,DC=org  (ad, user)
  O:DAG:DUD:AI(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;DA)(A;;LCRPLORC;;;AU)(OA;;CR;00299570-246d-11d0-a768-00aa006e0529;;S-1-5-21-1000-2000-3000-1122)(OA;;RP;4c164200-20c0-11d0-a768-00aa006e0529;;AU)
  who can do what
    DA (Domain Admins)                     FULL_CONTROL
    AU (NT AUTHORITY\Authenticated Users)  LIST_CHILDREN, READ_PROPERTY, LIST_OBJECT, READ_CONTROL
    S-1-5-21-1000-2000-3000-1122           LIST_CHILDREN, READ_PROPERTY, LIST_OBJECT, READ_CONTROL
                                           + CONTROL_ACCESS on User-Force-Change-Password
  findings
    high      SW106  Non-administrator can reset a password
                     S-1-5-21-1000-2000-3000-1122 holds User-Force-Change-Password (ACE 3 (OA;;CR;00299570-246d-11d0-a768-00aa006e0529;;S-1-5-21-1000-2000-3000-1122)).
    low       SW111  ACE that grants nothing
                     ACE 4 (OA;;RP;4c164200-20c0-11d0-a768-00aa006e0529;;AU): on this object, every right it grants was granted or denied earlier to a SID everyone it matches also holds.

3 descriptors, 4 findings: 2 critical, 1 high, 1 low
```
<!-- demo:end -->

`C:\Builds\tools` shows why order matters. The deny for user 1105 comes after the allow for
Users, so a member of both keeps READ_CONTROL and SYNCHRONIZE, which a deny for FILE_GENERIC_WRITE
also covers and would remove if it came first. Rows in "who can do what" are each principal with
the groups it implies (a domain user also holds Everyone, Authenticated Users and Users); a `+`
line is a right held only on one property, property set or extended right.

## Usage

There is no package on NuGet yet. Build it and run the DLL, or install it as a .NET tool from the
local package:

```bash
dotnet build -c Release
dotnet src/SddlWarden/bin/Release/net10.0/sddlwarden.dll 'O:BAD:(A;;GA;;;WD)'

dotnet pack src/SddlWarden -c Release -o nupkg
dotnet tool install --global --add-source nupkg SddlWarden
```

```
usage: sddlwarden [options] [SDDL ...]

  -f, --file PATH        read descriptors from PATH ('-' for stdin): one per line, optionally
                         "label<TAB>SDDL", or the JSON of Get-Acl / Get-ADObject | ConvertTo-Json
  -t, --type TYPE        file, directory, registry, service or ad (default file; JSON input
                         says file, registry or ad itself)
      --class CLASS      AD object class (user, group, computer, domainDNS, ...)
      --as SID[,SID]     also show the access of a caller holding these SIDs (aliases or S-1-...)
      --deny-only SID[,SID]
                         SIDs that caller holds for deny only, as UAC leaves Administrators
      --domain-sid SID   resolve DA, DU, EA and the other domain aliases
      --format FORMAT    text, json or sarif (default text)
      --fail-on LEVEL    exit 1 on a finding at or above LEVEL: critical, high, medium, low,
                         info or none (default high)
      --rules            list the rules
```

Exit status is 0 when nothing reaches `--fail-on`, 1 when something does, and 2 for a usage error,
input that cannot be read, or a descriptor that does not parse. The other descriptors in the same
run are still analysed and printed.

Getting descriptors out of Windows:

```powershell
# Files, directories and registry keys: Get-Acl's JSON carries the path, which sets the type
Get-Acl C:\Builds\*, HKLM:\SOFTWARE\ExampleVendor\* | ConvertTo-Json | sddlwarden -f -

# Services: one label<TAB>SDDL line each
Get-Service | ForEach-Object { "$($_.Name)`t$(sc.exe sdshow $_.Name | Select-Object -Last 1)" } |
  sddlwarden --type service -f -

# Active Directory: class, SID and name come along, and narrow the AD rules
Get-ADObject -Filter * -SearchBase 'OU=Groups,DC=example,DC=org' -Properties nTSecurityDescriptor, objectSid |
  ConvertTo-Json | sddlwarden --domain-sid (Get-ADDomain).DomainSID.Value -f -
```

`--format json` prints every result with the canonical SDDL, the access table (masks and right
names) and the findings. `--format sarif` writes SARIF 2.1.0 for code scanning; a finding from a
line of a file points at that line.

Labels come from files and from the objects being reviewed, so they are not trusted: control
characters, bidirectional overrides and isolates, zero-width characters and lone surrogates are
printed as `\u{XXXX}`.

## How access is worked out

For each principal named in the DACL, and for a caller given with `--as`, sddlwarden runs
MAXIMUM_ALLOWED access checking as Windows does:

- The descriptor is first put in the form Windows stores: generic rights in every ACE that is not
  inherit-only are mapped through the object type's generic mapping, files and keys drop bits
  outside the type's rights, and NTFS drops a repeated allow ACE ([ADR 2](docs/adr/0002-generic-rights-on-assignment.md)).
- ACEs are read in the order written. An allow grants what has not already been denied; a deny
  removes what has not already been granted. Inherit-only ACEs are skipped.
- The owner holds READ_CONTROL and WRITE_DAC before any ACE is read, unless an ACE for OWNER
  RIGHTS applies to the object, in which case that ACE says what the owner gets.
- A NULL DACL grants everything; an empty DACL grants nothing beyond the owner's two rights.
- Deny-only SIDs match deny ACEs and nothing else. SELF stands for the object's own SID.
- On directory objects, object ACEs apply through an object type list: a grant on a property set
  reaches its properties, a deny on a property reaches the set above it, and a node ends up with
  what all its children hold.

## Rules

| Rule | Severity | Finding |
|---|---|---|
| SW101 | critical | NULL DACL (`D:NO_ACCESS_CONTROL`): everyone has full control |
| SW102 | critical | A broad group holds WRITE_DAC or WRITE_OWNER, directly, through GENERIC_ALL, or as the owner |
| SW103 | high | A broad group can modify the object: write or append data and delete for a file; add files, subdirectories and delete children for a directory; set values, create subkeys and delete for a key; delete a service; write every property or delete for a directory object |
| SW104 | critical | A non-administrator holds SERVICE_CHANGE_CONFIG, or WRITE_DAC or WRITE_OWNER on a service, and so can run code as the service account |
| SW105 | critical | A non-administrator holds both DS-Replication-Get-Changes and DS-Replication-Get-Changes-All (DCSync), by those rights, all extended rights or GENERIC_ALL |
| SW106 | high | A non-administrator holds User-Force-Change-Password on a user or computer |
| SW107 | high, critical for a privileged group | A non-administrator can write a group's member attribute, or add itself through the Self-Membership validated write |
| SW108 | medium | A named user or group outside the privileged ones holds WRITE_DAC or WRITE_OWNER on a directory object |
| SW109 | medium or low | ACEs out of canonical order: medium when the order changes some caller's access, with the caller, the two ACEs and the rights named; low when it does not |
| SW110 | low | A deny ACE that never takes effect: everything it denies was granted earlier to a SID everyone it matches also holds, or it names CREATOR OWNER on the object itself, or no rights |
| SW111 | low | An allow ACE that grants nothing: its rights were settled earlier for everyone it matches, or it names CREATOR OWNER without inherit-only, or it has no rights once mapped |
| SW112 | info | Empty DACL, or only inherit-only ACEs: no one but the owner has access |

Broad groups are Everyone, Anonymous, Authenticated Users, Users, Guests, Interactive, Network,
the two app package groups, and Domain Users, Domain Guests and Domain Computers. Privileged ones
are SYSTEM, Administrators, the Account, Backup, Server and Print Operators, TrustedInstaller,
Domain and Enterprise Admins, Schema Admins, Domain Controllers, the read-only domain controller
groups, Key Admins and Enterprise Key Admins. Grants to privileged principals are not findings.

A rule reports a principal only for the rights it holds beyond the groups it implies, so
`(A;;GA;;;WD)(A;;FR;;;BU)` is one finding for Everyone, not another for Users. SW110 and SW111
judge ACEs on the object itself and leave inherited ACEs to the parent, where they can be fixed;
for a privileged group's deny they assume the group may be deny-only, as UAC leaves
Administrators, and so do not call a deny for Administrators after an allow for Administrators
ineffective.

### Severity

There is one rubric and no scores. Critical: any member of a broad group, or any non-administrator,
can take the object over, run code as the account behind it, or read the domain's secrets.
High: they can change what the object holds, or act on one account or group. Medium: the risk
needs a combination of group memberships, or comes from a delegation that may be intended and
should be checked. Low: the ACL does not do what it appears to, but no one gets more than it
seems. Info: a fact worth knowing, not a risk by itself. A rule's severity is fixed except where
the table says otherwise.

## Tested

```bash
dotnet test tests/SddlWarden.Tests --logger "console;verbosity=detailed"    # anywhere
dotnet test tests/SddlWarden.Oracle --logger "console;verbosity=detailed"   # Windows only
```

**Against Windows itself.** The oracle project calls advapi32, authz.dll and ntdll through
P/Invoke and compares, on Windows only (elsewhere its tests skip with a message saying why). The
numbers are from the last run here, on Windows 11 build 26300; the CI job prints its own to the
job summary.

| What | Compared | Result |
|---|---|---|
| Descriptors from a grammar, through ConvertStringSecurityDescriptorToSecurityDescriptorW and back | 100,000 | 97,891 accepted by both with identical canonical form, 2,109 refused by both, 0 disagreements |
| Mutants of those: one to four edits each (characters deleted, replaced or inserted, a slice copied, the string cut short or spliced onto another) | 500,000 | 34,440 identical, 465,552 refused by both, 8 deliberate differences, 0 disagreements |
| Every UTF-16 code unit at 14 positions where the parser reads numbers and separators | 917,490 | 1,038 identical, 916,452 refused by both, 0 disagreements |
| Canonical forms read back by both | 9,789 | all unchanged |
| Two-letter SID aliases | all 676 | 54 known to Windows and identical here; 15 domain-relative ones, which Windows refuses outside a domain and sddlwarden keeps symbolic until given a domain SID; 0 mismatches (the CI image does not know `AG`; see "Windows versions" below) |
| AuthzAccessCheck, MAXIMUM_ALLOWED, generated descriptors and tokens with deny-only SIDs | 100,000 | identical granted mask in 100,000 |
| AuthzAccessCheck with an object type list | 100,000 descriptors, 349,718 per-node grants | 0 differences |
| AccessCheck on the test process's own token (13 enabled SIDs, 2 deny-only) | 50,000 | 0 differences |
| File and registry generic mappings, read with NtQueryObject | 2 types | identical |
| DACLs set with SetFileSecurityW and RegSetKeySecurity and read back | 9,780 | stored form predicted exactly in 9,780 |

The deliberate differences are listed in [ADR 3](docs/adr/0003-parse-sddl-as-advapi32-does.md),
and a test checks that Windows still behaves the way each assumes.

What the oracle found, all fixed in sddlwarden rather than in the test:

- An ACE's opening parenthesis is optional, `((` after an ACE is allowed once, and an ACL with
  no ACEs may be followed by any number of `(`.
- A SID cut off just before `D:` may end in an empty sub-authority, because advapi32's digit
  check reads past the end of the token.
- A minus sign before a SID's revision or authority is refused (Windows splits the SID at each
  `-` first), although the C runtime would accept it.
- OWNER RIGHTS matches only an owner held enabled, not one held deny-only.
- Given a well-known user SID such as SYSTEM, Authz adds Everyone, Authenticated Users and
  Administrators to the context even with AUTHZ_SKIP_TOKEN_GROUPS. The oracle now uses a neutral
  user SID and adds the token's SIDs as groups.
- With an object type list, a node ends up with what all its children hold, applied once after
  the DACL is read and regardless of what was denied to the node itself.
- NTFS drops an allow ACE identical to an earlier one when a DACL is set, but not a repeated deny.
- Registry GENERIC_EXECUTE maps to 0x20039, not to KEY_EXECUTE (0x20019).

**Everywhere.** `tests/SddlWarden.Tests` holds 253 tests: Windows' answers for about 150
hand-picked strings (recorded, so Linux checks them too), access check and assignment
cases each confirmed by the oracle, a case for each rule firing and not firing, and the CLI's
exit status, inputs, escaping and output formats. Three property tests print their counts:

```
parser: 100,000 inputs, 35,815 parsed and stable, 64,185 refused with a parse error, 0 failures
analyzer: 12,000 descriptors, 7,448 no-effect claims (SW109 1,961, SW110 1,914, SW111 3,573), 178,752 access checks, 0 failures
analyzer: 19,558 generated descriptors across 5 object types analysed without an exception
```

The first feeds grammatical descriptors, mutants and random printable strings to the parser and
checks that nothing escapes but a parse error, and that the canonical form of a canonical form
is itself.

The second one is the check on the findings that say nothing changes: for each such claim the
ACE is removed (or the DACL put in canonical order) and access compared for 24 tokens that hold
the groups their SIDs imply, some with privileged groups deny-only. Writing it found three ways
the rules were wrong: an OWNER RIGHTS ACE always has an effect, because its presence takes the
owner's implicit rights away; a deny for a privileged group after an allow for the same group is
not dead, because UAC can leave the group deny-only; and whether an out-of-order pair of object
ACEs matters depends on where their GUIDs sit in the object type list.

**Mutation testing.** Stryker.NET 5.2.0 on the core library, with
`tests/SddlWarden.Tests/stryker-config.json`. Two things limit it, and both can leave mutants alive
that other tests would kill: the property tests are left out (they cover nearly every line, so
Stryker would run them for every mutant, at tens of seconds each), and the oracle tests are a
separate, Windows-only project that Stryker does not run. On this machine a full run did not
finish in reasonable time, so it was run in parts, and not every part was measured:

| Part | Killed | Timed out | Survived | No coverage | Score |
|---|---|---|---|---|---|
| `Access/` (access check, assignment, mappings, right names) | 205 | 4 | 7 | 0 | 96.76% |
| `Sddl/SddlParser.cs` | 242 | 22 | 64 | 10 | 78.11% |

The first run of `Access/` scored 72.22%. Its survivors pointed at real gaps: no test denied the
same right twice, denied a property and then granted the whole object, named the root of an
object type list in an ACE, or checked the name of every right. Those tests were added and the
part rerun. Of the seven survivors left, two are equivalent (a loop that starts one past the end
and does nothing; a parent search that differs only for a list with two roots), two change how
a deny reaches the ancestors of a node in a way the final roll-up of children hid in the test
that should have caught them, and three (which object types are trimmed, a generic bit combined with the specific bit it maps
to) had no test; tests for those three were added after the run and the part was not measured
again. In the parser most survivors are error-message strings, which no test pins, and the
skipping of spaces at places where only the oracle and the property tests exercise it. The
parser was measured before 55 more recorded Windows answers, aimed at those spaces and at
repeated flags and rights, were added; it was not measured again either.

Not measured: `Analysis/` (the rules, 488 mutants to test, which did not finish within 20 minutes
on two runners while another project's mutation run shared the machine), `Sddl/SidText.cs`,
`Sddl/CrtNumbers.cs`, `Sddl/SddlWriter.cs`, `Sddl/RightsText.cs` and the model classes. Those parts
are covered by the unit, property and oracle tests above, but how well those tests would catch a
change in them has not been measured.

## Reviewing sddlwarden itself

Its input is untrusted: descriptors and labels come from the systems being reviewed, and a
label is whatever someone named a file, key or group. What I checked in my own code:

- **Terminal output.** Labels, and anything quoted back from the input in an error (an unknown ACE
  type, a bad option), pass through one escaping function before they reach the terminal or
  stderr: C0 and C1 controls, DEL, bidirectional overrides and isolates, zero-width characters,
  line and paragraph separators and unpaired surrogates become `\u{XXXX}`. A file named with a
  right-to-left override cannot make `exe.txt` read as `txt.exe`, and an escape sequence in a
  group name cannot clear the screen. Quoted input in an error is cut to 200 characters. JSON and
  SARIF are written by `System.Text.Json`, which escapes everything outside printable ASCII.
- **Allocation.** Input is read up to 32 MiB per file or from stdin and refused beyond that,
  checked from the file size before reading and while reading stdin. JSON is parsed with a depth
  limit of 64. A single ACL is refused past 64 KiB, as Windows refuses it, which bounds a DACL at
  3,276 ACEs and a SID at 15 sub-authorities. The ordering rule keeps at most 256 candidate
  pairs per class of caller and tests at most 256, the AD access table at most 64 object types.
  Sub-authorities and rights masks that overflow saturate, as the C runtime does, and never throw.
- **Time.** The work per descriptor is quadratic in its ACEs at worst; at the 64 KiB limit that
  is seconds (see below), not minutes.
- **Side effects.** None. The tool reads the files it is given and writes to stdout and stderr.
  It does not open a network connection, call into Windows, or change any descriptor. The
  P/Invoke code lives only in the oracle test project.

## Not tested, and not done

- **Services and Active Directory against the real thing.** The oracle can set descriptors on a
  file and a registry key and ask the kernel and Authz about any descriptor, but it has no domain
  and does not create services. The service and AD generic mappings are the documented
  constants (winsvc.h, MS-ADTS 5.1.3.3), not observed ones, and the AD rules have been run on the
  hand-written `testdata/get-adobject.json`, not on a real directory. The `Get-ADObject` JSON
  shape is the one `ConvertTo-Json` is documented to produce at its default depth; it has not
  been checked against a live domain controller here.
- **Conditional ACEs, resource attributes, central access policy.** Refused at parse time with a
  clear error rather than ignored, because whether such an ACE applies depends on claims
  sddlwarden does not have.
- **Restricted tokens and integrity levels.** A restricted token is checked twice, once against
  its restricting SIDs; mandatory labels in the SACL (`ML` ACEs) can deny write, read or execute
  up from a lower integrity level. Neither is modelled: the parser reads `ML` ACEs and prints
  them, and the access table ignores them. Authz ignores them too, which is why the oracle did
  not catch it; the kernel does not.
- **Who is in which group.** A principal's row adds only the groups any member is certain to
  hold (Everyone, Authenticated Users, Users for domain users). Nested group membership, the
  groups of a particular user, and the effect of a domain's Pre-Windows 2000 Compatible Access
  setting on Anonymous are not known from a descriptor and are not guessed. `--as` lets you
  supply them.
- **Directory objects as a whole.** AD access also depends on the object's class, its schema
  default descriptor, inheritance from the parent, the AdminSDHolder process, and confidential
  attributes. sddlwarden reads one descriptor at a time, and puts every GUID its ACEs name at the
  same level of the object type list; which attributes belong to which property set is not in the
  tool, so an ACE on Personal-Information is not seen to cover, say, `telephoneNumber`.
- **SW109's low verdict.** When an out-of-order allow and deny can interact, sddlwarden tries a
  caller holding both SIDs under several object type layouts. If none differs it reports low and
  says that this is what it tried, which is evidence, not proof. When no allow and deny can
  interact (only allows, only denies, no right in common, or a SID no token holds) the order
  provably does not matter, the finding says so, and the property test checks that claim.
- **Performance at the limit.** A DACL at the 64 KiB limit takes a few seconds: 1,820 ACEs for
  1,820 different domain SIDs took about 4.5 seconds on a laptop (Release build), about one access
  check over the whole DACL per principal. Input is capped at 32 MiB per file or stdin, which
  bounds the number of descriptors, not the time.
- **Windows versions.** The oracle ran on Windows 11 (build 26300) here and runs on CI's
  `windows-latest`, which is Windows Server. They differ in one alias: `AG` (BUILTIN\Agent
  Users, S-1-5-32-586) is known to build 26300 and refused by the CI image. sddlwarden reads
  `AG`; when the oracle runs on a Windows that refuses it, the oracle tells sddlwarden to treat
  `AG` as unknown too, so the two are compared on the same alias set. Only aliases on a short,
  named list get that treatment, so any other alias Windows does not know is still a mismatch.
  Older Windows releases were not tried, and sddlwarden does not change its alias set to
  match the Windows that produced a descriptor.
- **Fuzzing beyond generated input.** The property and oracle tests use seeded generators and
  mutation, not a coverage-guided fuzzer.

## License

MIT. See [LICENSE](LICENSE).
