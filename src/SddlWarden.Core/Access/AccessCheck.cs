namespace SddlWarden.Access;

/// <summary>
/// The SIDs a caller holds. Enabled SIDs match allow and deny ACEs; deny-only SIDs (a UAC-
/// filtered Administrators group, say) match deny ACEs only. PrincipalSelf is what the SELF
/// alias (PS) stands for, the object's own SID when the object is an account.
/// </summary>
public sealed record AccessToken(IReadOnlySet<Sid> Enabled, IReadOnlySet<Sid> DenyOnly, Sid? PrincipalSelf = null)
{
    public static AccessToken Of(params Sid[] sids) => new(sids.ToHashSet(), new HashSet<Sid>());
}

/// <summary>One entry of an object type list, as in AccessCheckByType: a GUID at a level of the tree.</summary>
public readonly record struct ObjectTypeNode(int Level, Guid Type);

/// <summary>
/// AccessCheck for MAXIMUM_ALLOWED, written to match what Windows computes (the oracle tests
/// compare it with AuthzAccessCheck and with AccessCheck on a real token). ACEs are read in the
/// order written; a deny takes away only what has not been granted already; inherit-only ACEs
/// are skipped; the owner holds READ_CONTROL and WRITE_DAC before any ACE is read, unless an ACE
/// for OWNER RIGHTS applies to the object.
/// </summary>
public static class AccessCheck
{
    public const uint ReadControl = 0x20000;
    public const uint WriteDac = 0x40000;

    /// <summary>What a NULL or absent DACL grants when there is no generic mapping to take GenericAll from.</summary>
    public const uint AllStandardAndSpecific = 0x1FFFFF;

    public static uint MaximumAllowed(SecurityDescriptor sd, AccessToken token, uint? genericAll = null) =>
        MaximumAllowed(sd, token, [], genericAll)[0];

    /// <summary>
    /// The access granted to each node of <paramref name="objectTypes"/> (or, with no list, to the
    /// object as a whole). ACE masks are used as written, generic bits included, as AccessCheck
    /// uses them; see <see cref="Assignment"/> for the mapping Windows applies when a descriptor is
    /// set. A NULL or absent DACL grants <paramref name="genericAll"/>, the type's GenericAll.
    /// </summary>
    public static uint[] MaximumAllowed(SecurityDescriptor sd, AccessToken token, IReadOnlyList<ObjectTypeNode> objectTypes, uint? genericAll = null)
    {
        ArgumentNullException.ThrowIfNull(sd);
        ArgumentNullException.ThrowIfNull(token);
        ArgumentNullException.ThrowIfNull(objectTypes);
        var n = Math.Max(objectTypes.Count, 1);
        var parent = Parents(objectTypes);
        var granted = new uint[n];
        var denied = new uint[n];

        if (sd.Dacl is null || sd.Dacl.IsNull)
        {
            Array.Fill(granted, genericAll ?? AllStandardAndSpecific);
            return granted;
        }

        var aces = sd.Dacl.Aces;
        var owner = sd.Owner;
        var ownerHeld = owner is not null && token.Enabled.Contains(owner);
        if (ownerHeld && !aces.Any(a => !a.IsInheritOnly && a.Sid == WellKnownSids.OwnerRights))
        {
            Array.Fill(granted, ReadControl | WriteDac);
        }

        foreach (var ace in aces)
        {
            if (ace.IsInheritOnly || !(ace.IsAllow || ace.IsDeny))
            {
                continue;
            }
            if (!Matches(ace, sd, token))
            {
                continue;
            }
            var mask = ace.Mask;
            int target;
            if (ace.ObjectType is not { } type || (ace.Type != AceType.AccessAllowedObject && ace.Type != AceType.AccessDeniedObject))
            {
                target = 0;
            }
            else
            {
                target = IndexOf(objectTypes, type);
                if (target < 0)
                {
                    continue;
                }
            }
            if (ace.IsAllow)
            {
                Grant(target, mask, granted, denied, parent);
            }
            else
            {
                Deny(target, mask, granted, denied, parent);
            }
        }
        RollUp(granted, denied, parent);
        return granted;
    }

    private static bool Matches(Ace ace, SecurityDescriptor sd, AccessToken token)
    {
        var sid = ace.Sid;
        if (sid == WellKnownSids.OwnerRights)
        {
            // OWNER RIGHTS stands for an owner the caller holds; a deny-only owner is not one.
            return sd.Owner is not null && token.Enabled.Contains(sd.Owner);
        }
        if (sid == WellKnownSids.PrincipalSelf)
        {
            sid = token.PrincipalSelf;
        }
        if (sid is null)
        {
            return false;
        }
        return token.Enabled.Contains(sid) || (ace.IsDeny && token.DenyOnly.Contains(sid));
    }

    private static int IndexOf(IReadOnlyList<ObjectTypeNode> types, Guid type)
    {
        for (var i = 0; i < types.Count; i++)
        {
            if (types[i].Type == type)
            {
                return i;
            }
        }
        return -1;
    }

    private static int[] Parents(IReadOnlyList<ObjectTypeNode> types)
    {
        var parent = new int[Math.Max(types.Count, 1)];
        parent[0] = -1;
        for (var i = 1; i < types.Count; i++)
        {
            var j = i - 1;
            while (j >= 0 && types[j].Level >= types[i].Level)
            {
                j--;
            }
            parent[i] = j;
        }
        return parent;
    }

    private static IEnumerable<int> Subtree(int node, int[] parent)
    {
        yield return node;
        for (var i = node + 1; i < parent.Length; i++)
        {
            var p = parent[i];
            while (p > node)
            {
                p = parent[p];
            }
            if (p != node)
            {
                yield break;
            }
            yield return i;
        }
    }

    private static void Grant(int node, uint mask, uint[] granted, uint[] denied, int[] parent)
    {
        foreach (var i in Subtree(node, parent))
        {
            granted[i] |= mask & ~denied[i];
        }
    }

    /// <summary>Once the DACL is read, a node holds whatever every one of its children holds.</summary>
    private static void RollUp(uint[] granted, uint[] denied, int[] parent)
    {
        for (var p = parent.Length - 1; p >= 0; p--)
        {
            var all = uint.MaxValue;
            var any = false;
            for (var c = p + 1; c < parent.Length; c++)
            {
                if (parent[c] == p)
                {
                    all &= granted[c];
                    any = true;
                }
            }
            if (any)
            {
                granted[p] |= all;
            }
        }
    }

    private static void Deny(int node, uint mask, uint[] granted, uint[] denied, int[] parent)
    {
        foreach (var i in Subtree(node, parent))
        {
            denied[i] |= mask & ~granted[i];
        }
        for (var p = parent[node]; p >= 0; p = parent[p])
        {
            denied[p] |= mask & ~granted[p];
        }
    }
}
