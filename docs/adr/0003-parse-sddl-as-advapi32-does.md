# 3. Parse SDDL the way advapi32 does, quirks included

Status: accepted

## Context

SDDL has a grammar on paper and a parser in advapi32 that accepts more and less than the paper.
It ignores text after the last ACE, makes an ACE's opening parenthesis optional, reads a SID's
numbers with the C runtime's wcstoul (so a revision can be written in hex, or with Arabic-Indic
digits), saturates a sub-authority that overflows, and accepts an empty last sub-authority in one
place because a check reads past the end of the token.

A tool that reads security descriptors for review can parse the documented grammar strictly,
which is simpler, or follow Windows. If it is stricter, it refuses descriptors Windows accepts and
stores, and those are the ones nobody else looked at closely. If it is looser in a different way,
it reports a descriptor other than the one Windows applies.

## Decision

Follow advapi32, measured rather than read about. ConvertStringSecurityDescriptorToSecurityDescriptorW
and the conversion back are the oracle: generated descriptors, mutants of them, and every UTF-16
code unit at fourteen positions are compared for acceptance and for canonical form. sddlwarden's
canonical output is what Windows prints for the same input.

Depart from Windows in a few places on purpose, and test that Windows still behaves the way the
departure assumes:

- conditional ACEs (XA, XD, XU, ZA), resource attributes (RA), scoped policy (SP) and the other
  types whose meaning depends on claims are refused, because sddlwarden cannot evaluate them and
  should not pretend an ACE that may apply does not;
- a second `D:` after `D:NO_ACCESS_CONTROL` is refused, although Windows accepts it;
- SIDs that Windows converts but cannot print (revision 2, sixteen sub-authorities) are refused.

## Consequences

- The parser is longer and odder than a grammar would suggest, and each oddity has a test with
  the Windows answer recorded, so the Linux build checks it too.
- Inputs that round-trip through Windows round-trip here, byte for byte.
- When Windows changes, the oracle job fails before the parser silently diverges.
