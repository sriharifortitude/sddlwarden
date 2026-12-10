# 2. Map generic rights where Windows does: when a descriptor is set

Status: accepted

## Context

An ACE in SDDL often grants GA, GR or GW. A natural reading is that AccessCheck maps those through
the object type's generic mapping when it reads the ACE. The oracle showed it does not: given
`D:(A;;GA;;;WD)` and a request for MAXIMUM_ALLOWED, both AuthzAccessCheck and AccessCheck grant the
raw bits, and GENERIC_ALL itself is not a right anyone is checked for, so the ACE grants nothing
useful.

What makes GA work in practice is that the descriptor never reaches AccessCheck in that form.
SetFileSecurity, RegSetKeySecurity and the other ways of setting a descriptor map generic bits in
every ACE that applies to the object, and leave them in inherit-only ACEs for the children to map
in turn. Files and keys also drop every bit outside the type's GenericAll, and NTFS drops an allow
ACE identical to an earlier one.

## Decision

Analyse the descriptor as Windows would store it (`Access/Assignment.cs`): map generic bits in
ACEs that are not inherit-only, through the mapping of the object type the user names, then trim
and deduplicate as files and keys do. The access check itself uses masks as written, like
Windows.

The file and registry mappings are the kernel's, read with NtQueryObject in the oracle; registry
GENERIC_EXECUTE turned out to be 0x20039, not KEY_EXECUTE's 0x20019. Assignment is checked by
setting 9,780 generated DACLs on a scratch file and a volatile registry key and reading them back.
The service and AD mappings are the documented constants of the service control manager and of
MS-ADTS: those run in user mode, and the oracle has no service or domain to set descriptors on.

## Consequences

- The object type matters. The same SDDL gives different answers as a file, a key, a service or a
  directory object, so the CLI takes `--type`, and takes it from Get-Acl's path or Get-ADObject's
  output when the input is JSON.
- A descriptor that was never set anywhere, typed in by hand, is judged as it would be once set.
  That is what a reviewer wants to know about it.
- For services and AD the mapping is assumed, not observed, and the README says so.
