using SddlWarden.Access;
using SddlWarden.Sddl;

namespace SddlWarden.Analysis;

/// <summary>What the descriptor is on. For directory objects the class and SID, when known, narrow the AD rules.</summary>
public sealed record Target(ObjectKind Kind, string? ObjectClass = null, Sid? ObjectSid = null, string? Name = null);

/// <summary>A finding. <see cref="AceIndex"/> counts from 1 in the DACL as written.</summary>
public sealed record Finding(Rule Rule, Severity Severity, string Message, int? AceIndex = null, Sid? Principal = null);

/// <summary>What one principal (with the groups it implies) can do. ObjectRights lists rights held only on a property, property set or extended right.</summary>
public sealed record PrincipalAccess(Sid? Principal, string Display, uint Rights, IReadOnlyList<string> Names, IReadOnlyList<string> ObjectRights);

public sealed record Report(SecurityDescriptor Descriptor, string Canonical, Target Target, IReadOnlyList<PrincipalAccess> Access, IReadOnlyList<Finding> Findings);

public static class Analyzer
{
    private const uint WriteOwner = 0x80000;
    private const uint ControlAccess = 0x100;
    private const uint WriteProperty = 0x20;
    private const uint SelfWrite = 0x8;
    private const int MaxOrderPairs = 256;
    private const int MaxObjectTypes = 64;

    internal const string NoEffectPhrase = "no caller's access depends on the order";

    /// <summary>Stands in for the object's own SID when an ACE names SELF.</summary>
    private static readonly Sid Self = Sid.Parse("S-1-5-21-0-0-0-4294967295");

    public static Report Analyze(SecurityDescriptor sd, Target target, SddlOptions? options = null)
    {
        ArgumentNullException.ThrowIfNull(sd);
        ArgumentNullException.ThrowIfNull(target);
        var run = new Run(sd, target, options);
        return new Report(sd, SddlWriter.Write(sd, options), target, run.AccessTable(), run.Findings());
    }

    /// <summary>What a caller holding <paramref name="token"/> can do, computed as for the access table.</summary>
    public static PrincipalAccess AccessFor(SecurityDescriptor sd, Target target, AccessToken token, string display, SddlOptions? options = null)
    {
        ArgumentNullException.ThrowIfNull(sd);
        ArgumentNullException.ThrowIfNull(target);
        ArgumentNullException.ThrowIfNull(token);
        return new Run(sd, target, options).Entry(null, display, token);
    }

    private sealed class Run
    {
        private readonly SecurityDescriptor sd;
        private readonly SecurityDescriptor assigned;
        private readonly Target target;
        private readonly SddlOptions? options;
        private readonly GenericMapping mapping;
        private readonly IReadOnlyList<Ace> aces;
        private readonly uint[] mapped;
        private readonly bool ownerRightsPresent;
        private readonly Dictionary<Sid, uint> rights = [];
        private readonly Dictionary<Sid, uint[]> extended = [];
        private readonly List<Finding> findings = [];

        public Run(SecurityDescriptor sd, Target target, SddlOptions? options)
        {
            this.sd = sd;
            this.target = target;
            this.options = options;
            mapping = ObjectKinds.MappingOf(target.Kind);
            assigned = Assignment.Apply(sd, target.Kind);
            aces = sd.Dacl?.Aces ?? [];
            var trim = target.Kind is ObjectKind.File or ObjectKind.Directory or ObjectKind.RegistryKey ? mapping.All : uint.MaxValue;
            mapped = aces.Select(a => a.IsInheritOnly ? a.Mask : mapping.Map(a.Mask) & trim).ToArray();
            ownerRightsPresent = aces.Any(a => !a.IsInheritOnly && a.Sid == WellKnownSids.OwnerRights);
        }

        private bool IsDirectory => target.Kind == ObjectKind.DirectoryObject;

        public List<PrincipalAccess> AccessTable()
        {
            return Named().Select(p => Entry(p, Principals.Describe(p, options), Token(Principals.TokenFor(p)))).ToList();
        }

        public PrincipalAccess Entry(Sid? principal, string display, AccessToken token)
        {
            var nodes = IsDirectory ? ObjectTypeList() : [];
            var r = principal is not null ? Rights(principal) : AccessCheck.MaximumAllowed(assigned, token, mapping.All);
            var granted = nodes.Count > 2 ? AccessCheck.MaximumAllowed(assigned, token, nodes, mapping.All) : [];
            var objectRights = new List<string>();
            for (var i = 2; i < nodes.Count; i++)
            {
                var only = granted[i] & ~r;
                if (only != 0)
                {
                    objectRights.Add($"{string.Join(" ", ObjectKinds.Names(target.Kind, only))} on {DirectoryGuids.Describe(nodes[i].Type)}");
                }
            }
            return new PrincipalAccess(principal, display, r, r == 0 ? [] : ObjectKinds.Names(target.Kind, r), objectRights);
        }

        public List<Finding> Findings()
        {
            if (sd.Dacl is { IsNull: true })
            {
                findings.Add(new(Rules.NullDacl, Severity.Critical, "D:NO_ACCESS_CONTROL: every caller, anonymous included, has full control."));
                return findings;
            }
            if (sd.Dacl is null)
            {
                return findings;
            }
            if (aces.All(a => a.IsInheritOnly))
            {
                findings.Add(new(Rules.EmptyDacl, Severity.Info, aces.Count == 0
                    ? "The DACL is empty: only the owner has access (READ_CONTROL and WRITE_DAC)."
                    : "Every ACE is inherit-only: only the owner has access to the object itself (READ_CONTROL and WRITE_DAC)."));
            }
            foreach (var p in Named())
            {
                var cls = Principals.Classify(p);
                if (cls is PrincipalClass.Privileged or PrincipalClass.Placeholder)
                {
                    continue;
                }
                var own = Own(p);
                if (cls == PrincipalClass.Broad)
                {
                    Report(Rules.BroadControl, p, own & (AccessCheck.WriteDac | WriteOwner), "{0} holds {1}{2}; any member can grant themselves full control.");
                    Report(Rules.BroadWrite, p, own & ModifyRights(), "{0} holds {1}{2}.");
                }
                if (target.Kind == ObjectKind.Service)
                {
                    var bits = 0x2u | (cls == PrincipalClass.Broad ? 0 : AccessCheck.WriteDac | WriteOwner);
                    Report(Rules.ServiceConfig, p, own & bits, "{0} holds {1}{2}; it can point the service at its own binary.");
                }
                if (IsDirectory)
                {
                    if (cls == PrincipalClass.Other)
                    {
                        Report(Rules.DirectoryTakeover, p, own & (AccessCheck.WriteDac | WriteOwner), "{0} holds {1}{2}.");
                    }
                    DirectoryRights(p);
                }
            }
            Order();
            Redundancy();
            return findings;
        }

        private void DirectoryRights(Sid p)
        {
            var cls = ObjectClass();
            List<ObjectTypeNode> nodes =
            [
                new(0, Guid.Empty),
                new(1, DirectoryGuids.GetChanges),
                new(1, DirectoryGuids.GetChangesAll),
                new(1, DirectoryGuids.ForceChangePassword),
                new(1, DirectoryGuids.Member),
            ];
            var held = Extended(p, nodes);
            var implied = new uint[nodes.Count];
            foreach (var q in Principals.TokenFor(p).Where(q => q != p))
            {
                var r = Extended(q, nodes);
                for (var i = 0; i < r.Length; i++)
                {
                    implied[i] |= r[i];
                }
            }
            bool Has(int node, uint bit) => (held[node] & bit) != 0;
            bool Own(int node, uint bit) => (held[node] & ~implied[node] & bit) != 0;
            var who = Principals.Describe(p, options);

            if (cls is null or "domaindns" && Has(1, ControlAccess) && Has(2, ControlAccess) && (Own(1, ControlAccess) || Own(2, ControlAccess)))
            {
                findings.Add(new(Rules.DcSync, Severity.Critical,
                    $"{who} holds DS-Replication-Get-Changes and DS-Replication-Get-Changes-All{Via(p, ControlAccess)}.", FirstAce(p, ControlAccess), p));
            }
            if (cls is null or "user" or "computer" or "inetorgperson" or "msds-managedserviceaccount" or "msds-groupmanagedserviceaccount"
                && Own(3, ControlAccess))
            {
                findings.Add(new(Rules.ForcePassword, Severity.High,
                    $"{who} holds User-Force-Change-Password{Via(p, ControlAccess)}.", FirstAce(p, ControlAccess), p));
            }
            if (cls is null or "group")
            {
                var privileged = target.ObjectSid is { } s && Principals.Classify(s) == PrincipalClass.Privileged
                    || target.Name is { } n && Principals.IsPrivilegedGroupName(n);
                var severity = privileged ? Severity.Critical : Severity.High;
                var of = privileged ? "this privileged group" : "the group";
                if (Own(4, WriteProperty))
                {
                    findings.Add(new(Rules.MemberWrite, severity,
                        $"{who} can write the member attribute of {of}{Via(p, WriteProperty)}.", FirstAce(p, WriteProperty), p));
                }
                else if (Own(4, SelfWrite))
                {
                    findings.Add(new(Rules.MemberWrite, severity,
                        $"{who} can add itself to {of} (Self-Membership){Via(p, SelfWrite)}.", FirstAce(p, SelfWrite), p));
                }
            }
        }

        private string? ObjectClass() => target.ObjectClass?.ToLowerInvariant();

        private uint[] Extended(Sid p, List<ObjectTypeNode> nodes)
        {
            if (!extended.TryGetValue(p, out var r))
            {
                r = AccessCheck.MaximumAllowed(assigned, Token(Principals.TokenFor(p)), nodes, mapping.All);
                extended[p] = r;
            }
            return r;
        }

        private uint ModifyRights() => target.Kind switch
        {
            ObjectKind.File => 0x2 | 0x4 | 0x10000,
            ObjectKind.Directory => 0x2 | 0x4 | 0x40 | 0x10000,
            ObjectKind.RegistryKey => 0x2 | 0x4 | 0x10000,
            ObjectKind.Service => 0x10000,
            _ => WriteProperty | 0x40 | 0x10000,
        };

        private void Report(Rule rule, Sid p, uint bits, string format)
        {
            if (bits == 0)
            {
                return;
            }
            var names = string.Join(", ", ObjectKinds.Names(target.Kind, bits));
            var message = string.Format(System.Globalization.CultureInfo.InvariantCulture, format, Principals.Describe(p, options), names, Via(p, bits));
            findings.Add(new(rule, rule.Severity, message, FirstAce(p, bits), p));
        }

        private string Via(Sid p, uint bits)
        {
            var parts = new List<string>();
            if (p == sd.Owner && !ownerRightsPresent && (bits & (AccessCheck.ReadControl | AccessCheck.WriteDac)) != 0)
            {
                parts.Add("as the owner");
            }
            var shown = 0;
            for (var i = 0; i < aces.Count && shown < 3; i++)
            {
                var a = aces[i];
                if (a.IsAllow && !a.IsInheritOnly && a.Sid == p && (mapped[i] & bits) != 0)
                {
                    parts.Add($"ACE {i + 1} {SddlWriter.FormatAce(a, options)}");
                    shown++;
                }
            }
            return parts.Count == 0 ? "" : " (" + string.Join("; ", parts) + ")";
        }

        private int? FirstAce(Sid p, uint bits)
        {
            for (var i = 0; i < aces.Count; i++)
            {
                if (aces[i].IsAllow && !aces[i].IsInheritOnly && aces[i].Sid == p && (mapped[i] & bits) != 0)
                {
                    return i + 1;
                }
            }
            return null;
        }

        /// <summary>The owner and each SID named by an ACE that applies to the object, in order of appearance.</summary>
        private List<Sid> Named()
        {
            var list = new List<Sid>();
            if (sd.Owner is { } o && Principals.Classify(o) != PrincipalClass.Placeholder)
            {
                list.Add(o);
            }
            if (sd.Dacl is { IsNull: true })
            {
                list.Add(WellKnownSids.Everyone);
            }
            foreach (var a in aces)
            {
                if (!a.IsInheritOnly && (a.IsAllow || a.IsDeny) && a.Sid != WellKnownSids.OwnerRights && a.Sid != WellKnownSids.PrincipalSelf
                    && Principals.Classify(a.Sid) != PrincipalClass.Placeholder)
                {
                    list.Add(a.Sid);
                }
            }
            return list.Distinct().ToList();
        }

        private static AccessToken Token(IEnumerable<Sid> sids) => new(sids.ToHashSet(), new HashSet<Sid>());

        private uint Rights(Sid p)
        {
            if (!rights.TryGetValue(p, out var r))
            {
                r = AccessCheck.MaximumAllowed(assigned, Token(Principals.TokenFor(p)), mapping.All);
                rights[p] = r;
            }
            return r;
        }

        /// <summary>The rights <paramref name="p"/> holds that the groups it implies do not.</summary>
        private uint Own(Sid p)
        {
            var r = Rights(p);
            foreach (var q in Principals.TokenFor(p))
            {
                if (q != p)
                {
                    r &= ~Rights(q);
                }
            }
            return r;
        }

        private List<ObjectTypeNode> ObjectTypeList()
        {
            // A node whose children all hold a right holds it too; a child no ACE names keeps the root honest.
            var nodes = new List<ObjectTypeNode> { new(0, Guid.Empty), new(1, Guid.AllBitsSet) };
            foreach (var g in aces.Where(a => !a.IsInheritOnly && a.ObjectType is not null).Select(a => a.ObjectType!.Value).Distinct().Take(MaxObjectTypes))
            {
                nodes.Add(new(1, g));
            }
            return nodes;
        }

        private static int Rank(Ace a) => a.IsInherited ? 2 : a.IsDeny ? 0 : 1;

        /// <summary>
        /// SW109. A pair written against canonical order matters when one is an allow, the other a
        /// deny, they share rights, and a caller can match both; such a caller's access is computed
        /// both ways. Pairs that cannot interact (two allows, two denies, no right in common, a SID
        /// no one holds) are the ones for which order provably does not matter.
        /// </summary>
        private void Order()
        {
            var relevant = Enumerable.Range(0, aces.Count).Where(i => aces[i].IsAllow || aces[i].IsDeny).ToList();
            int? firstInversion = null;
            // Pairs to try, by how likely one caller holds both SIDs; at most MaxOrderPairs of each.
            var buckets = Enumerable.Range(0, 4).Select(_ => new List<(int I, int J)>()).ToArray();
            var interacting = false;
            for (var x = 0; x < relevant.Count; x++)
            {
                for (var y = x + 1; y < relevant.Count; y++)
                {
                    int i = relevant[x], j = relevant[y];
                    if (Rank(aces[i]) <= Rank(aces[j]))
                    {
                        continue;
                    }
                    firstInversion ??= j;
                    if (aces[i].IsAllow == aces[j].IsAllow || aces[i].IsInheritOnly || aces[j].IsInheritOnly
                        || (mapped[i] & mapped[j]) == 0 || HoldersOf(i) is null || HoldersOf(j) is null)
                    {
                        continue;
                    }
                    interacting = true;
                    var bucket = buckets[Math.Max(Plausibility(aces[i].Sid), Plausibility(aces[j].Sid))];
                    if (bucket.Count < MaxOrderPairs)
                    {
                        bucket.Add((i, j));
                    }
                }
            }
            // Try the likeliest callers first: a SYSTEM token does not also hold a user's SID.
            foreach (var (i, j) in buckets.SelectMany(b => b).Take(MaxOrderPairs))
            {
                var token = PairToken(HoldersOf(i)!.Union(HoldersOf(j)!));
                foreach (var nodes in TypeLists(aces[i].ObjectType, aces[j].ObjectType))
                {
                    var asWritten = AccessCheck.MaximumAllowed(assigned, token, nodes, mapping.All);
                    var reordered = AccessCheck.MaximumAllowed(Canonical(), token, nodes, mapping.All);
                    var k = Enumerable.Range(0, nodes.Count).FirstOrDefault(n => asWritten[n] != reordered[n], -1);
                    if (k < 0)
                    {
                        continue;
                    }
                    var gained = asWritten[k] & ~reordered[k];
                    var lost = reordered[k] & ~asWritten[k];
                    var both = $"{Principals.Describe(aces[i].Sid, options)} and {Principals.Describe(aces[j].Sid, options)}";
                    var effect = gained != 0
                        ? $"gets {Names(gained)} as written, which canonical order would deny"
                        : $"is refused {Names(lost)} as written, which canonical order would grant";
                    var where = nodes[k].Type == Guid.Empty ? "" : $" on {DirectoryGuids.Describe(nodes[k].Type)}";
                    findings.Add(new(Rules.NonCanonical, Severity.Medium,
                        $"ACE {j + 1} {SddlWriter.FormatAce(aces[j], options)} belongs before ACE {i + 1} {SddlWriter.FormatAce(aces[i], options)}. A caller holding {both} {effect}{where}.",
                        j + 1));
                    return;
                }
            }
            if (firstInversion is { } f)
            {
                var consequence = interacting
                    ? "no caller sddlwarden tried (each pair of SIDs an out-of-order allow and deny name) gets different access for it"
                    : NoEffectPhrase;
                findings.Add(new(Rules.NonCanonical, Severity.Low,
                    $"ACE {f + 1} {SddlWriter.FormatAce(aces[f], options)} is out of canonical order, but {consequence}. Tools that rewrite the DACL may reorder it.",
                    f + 1));
            }
        }

        private static int Plausibility(Sid sid) => sid == WellKnownSids.LocalSystem ? 3 : Principals.Classify(sid) switch
        {
            PrincipalClass.Broad => 0,
            PrincipalClass.Privileged => 2,
            _ => 1,
        };

        private static AccessToken PairToken(IEnumerable<Sid> sids)
        {
            var enabled = sids.Select(s => s == WellKnownSids.PrincipalSelf ? Self : s).ToHashSet();
            return new AccessToken(enabled, new HashSet<Sid>(), enabled.Contains(Self) ? Self : null);
        }

        /// <summary>
        /// The ways two object types can sit in an object type list: siblings, either one the
        /// child of the other, either one the root; with and without a sibling neither ACE names.
        /// </summary>
        private static IEnumerable<List<ObjectTypeNode>> TypeLists(Guid? a, Guid? b)
        {
            var types = new[] { a, b }.OfType<Guid>().Distinct().ToList();
            List<List<ObjectTypeNode>> lists = types.Count switch
            {
                0 => [[new(0, Guid.Empty)]],
                1 => [[new(0, Guid.Empty), new(1, types[0])], [new(0, types[0])]],
                _ =>
                [
                    [new(0, Guid.Empty), new(1, types[0]), new(1, types[1])],
                    [new(0, Guid.Empty), new(1, types[0]), new(2, types[1])],
                    [new(0, Guid.Empty), new(1, types[1]), new(2, types[0])],
                    [new(0, types[0]), new(1, types[1])],
                    [new(0, types[1]), new(1, types[0])],
                ],
            };
            foreach (var list in lists)
            {
                yield return list;
                yield return [.. list, new(1, Guid.AllBitsSet)];
            }
        }

        private string Names(uint bits) => string.Join(", ", ObjectKinds.Names(target.Kind, bits));

        private SecurityDescriptor? canonical;

        private SecurityDescriptor Canonical()
        {
            if (canonical is not null)
            {
                return canonical;
            }
            var ordered = assigned.Dacl!.Aces.Select((a, i) => (a, i)).OrderBy(t => Rank(t.a)).ThenBy(t => t.i).Select(t => t.a).ToList();
            canonical = assigned with { Dacl = assigned.Dacl with { Aces = ordered } };
            return canonical;
        }

        /// <summary>
        /// The SIDs every caller matching <paramref name="sid"/> holds, or null for a SID no token
        /// holds (CREATOR OWNER and CREATOR GROUP outside inheritance).
        /// </summary>
        private HashSet<Sid>?[]? holdersOf;

        private HashSet<Sid>? HoldersOf(int ace)
        {
            holdersOf ??= aces.Select(a => Holders(a.Sid)).ToArray();
            return holdersOf[ace];
        }

        private HashSet<Sid>? Holders(Sid sid)
        {
            if (Principals.Classify(sid) == PrincipalClass.Placeholder)
            {
                return null;
            }
            if (sid == WellKnownSids.PrincipalSelf)
            {
                return [sid];
            }
            if (sid == WellKnownSids.OwnerRights)
            {
                return sd.Owner is { } o ? [.. Principals.TokenFor(o), sid] : null;
            }
            var set = Principals.TokenFor(sid).ToHashSet();
            if (sid == sd.Owner)
            {
                set.Add(WellKnownSids.OwnerRights);
            }
            return set;
        }

        private static bool Covers(Ace earlier, Ace later) =>
            earlier.ObjectType is null || !earlier.IsObjectAce || (later.IsObjectAce && later.ObjectType == earlier.ObjectType);

        /// <summary>SW110 and SW111: ACEs whose every right was settled, for everyone they match, before they are read.</summary>
        private void Redundancy()
        {
            for (var k = 0; k < aces.Count; k++)
            {
                var a = aces[k];
                // An inherited ACE is fixed on the parent, not here.
                if (a.IsInheritOnly || a.IsInherited || !(a.IsAllow || a.IsDeny))
                {
                    continue;
                }
                // The only OWNER RIGHTS ACE takes the owner's implicit rights away, whatever it grants.
                if (a.Sid == WellKnownSids.OwnerRights && aces.Count(e => !e.IsInheritOnly && e.Sid == WellKnownSids.OwnerRights) == 1)
                {
                    continue;
                }
                var rule = a.IsDeny ? Rules.IneffectiveDeny : Rules.GrantsNothing;
                var text = $"ACE {k + 1} {SddlWriter.FormatAce(a, options)}";
                if (Principals.Classify(a.Sid) == PrincipalClass.Placeholder)
                {
                    findings.Add(new(rule, rule.Severity, $"{text} names {Principals.Describe(a.Sid, options)}, which is replaced only when the ACE is inherited; on the object itself it matches no one.", k + 1, a.Sid));
                    continue;
                }
                if (mapped[k] == 0)
                {
                    findings.Add(new(rule, rule.Severity, $"{text} names no rights.", k + 1, a.Sid));
                    continue;
                }
                if (HoldersOf(k) is not { } holders)
                {
                    continue;
                }
                // UAC can leave a privileged group deny-only: then a deny for it still matches
                // when the earlier allow for it does not.
                var denyOnlyPossible = a.IsDeny && Principals.Classify(a.Sid) == PrincipalClass.Privileged;
                var settled = 0u;
                if (sd.Owner is { } owner && holders.Contains(owner) && !ownerRightsPresent && !(denyOnlyPossible && owner == a.Sid))
                {
                    settled |= AccessCheck.ReadControl | AccessCheck.WriteDac;
                }
                for (var i = 0; i < k; i++)
                {
                    var e = aces[i];
                    if (e.IsInheritOnly || !(e.IsAllow || (a.IsAllow && e.IsDeny)) || !holders.Contains(e.Sid) || !Covers(e, a))
                    {
                        continue;
                    }
                    if (denyOnlyPossible && (e.Sid == a.Sid || (e.Sid == WellKnownSids.OwnerRights && sd.Owner == a.Sid)))
                    {
                        continue;
                    }
                    settled |= mapped[i];
                    if ((mapped[k] & ~settled) == 0)
                    {
                        break;
                    }
                }
                if ((mapped[k] & ~settled) == 0)
                {
                    var why = a.IsDeny
                        ? "on this object, every right it denies was granted earlier to a SID everyone it matches also holds"
                        : "on this object, every right it grants was granted or denied earlier to a SID everyone it matches also holds";
                    findings.Add(new(rule, rule.Severity, $"{text}: {why}.", k + 1, a.Sid));
                }
            }
        }
    }
}
