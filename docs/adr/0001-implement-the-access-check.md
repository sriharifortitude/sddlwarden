# 1. Implement the access check here, and test it against Windows

Status: accepted

## Context

"Who can do what" is the answer AccessCheck gives, and Windows will give it on request:
AuthzAccessCheck takes a descriptor and a set of SIDs, and AccessCheck takes a token. Calling
them would be correct by definition.

It would also tie the tool to Windows. The descriptors worth reading come from Get-Acl exports,
`sc.exe sdshow` output and AD dumps that people collect on one machine and read on another, often
in a Linux pipeline. Authz also answers a slightly different question from the one asked: given a
well-known user SID such as SYSTEM it adds Everyone, Authenticated Users and Administrators to the
context even with AUTHZ_SKIP_TOKEN_GROUPS, and it masks the result to the standard and specific
rights. And the rules need more than one answer per descriptor: what each principal holds beyond
the groups it implies, what a caller holding two SIDs gets with the ACEs in another order, what
changes if one ACE is removed. That is thousands of checks for one DACL.

## Decision

Implement MAXIMUM_ALLOWED access checking in C# (`Access/AccessCheck.cs`), including object
type lists, and treat it as a claim to test. The oracle project calls Windows through P/Invoke and
compares, on Windows only:

- AuthzAccessCheck with AUTHZ_RM_FLAG_NO_AUDIT and AUTHZ_SKIP_TOKEN_GROUPS, on a neutral user SID
  with the token's SIDs added by AuthzAddSidsToContext, enabled or deny-only, with and without an
  object type list;
- AccessCheck on the test process's own token, which on a UAC-filtered session holds
  Administrators deny-only.

Differences found that way were fixed in the implementation, not in the test: that OWNER RIGHTS
matches only an enabled owner, that an object ACE for OWNER RIGHTS still removes the owner's
implicit rights, that a type list's parent ends up with what all its children hold regardless of
what was denied to the parent, and the Authz behaviour above, which the oracle works around
rather than copies.

## Consequences

- The tool runs anywhere .NET runs, and the rules can ask as many questions as they need.
- The check is as good as the oracle's coverage. Restricted tokens (a second SID list checked
  separately), conditional ACEs, mandatory integrity labels and central access policies are not
  implemented; the README says so, and the parser refuses conditional ACEs rather than ignoring
  them.
- The Linux CI job runs the unit and property tests only; the comparison with Windows runs in the
  Windows job.
