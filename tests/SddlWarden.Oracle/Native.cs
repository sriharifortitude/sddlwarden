using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;

namespace SddlWarden.Oracle;

[SupportedOSPlatform("windows")]
internal static partial class Native
{
    internal const uint SddlRevision1 = 1;
    // Owner, group, DACL, SACL, label, resource attributes, scoped policy, trust label, access filter.
    internal const uint AllSecurityInformation = 0x1 | 0x2 | 0x4 | 0x8 | 0x10 | 0x20 | 0x40 | 0x80 | 0x100;

    [LibraryImport("advapi32.dll", EntryPoint = "ConvertStringSecurityDescriptorToSecurityDescriptorW", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool ConvertStringSdToSd(string sddl, uint revision, out IntPtr sd, out uint size);

    [LibraryImport("advapi32.dll", EntryPoint = "ConvertSecurityDescriptorToStringSecurityDescriptorW", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool ConvertSdToString(IntPtr sd, uint revision, uint securityInformation, out IntPtr sddl, out uint length);

    [LibraryImport("advapi32.dll", EntryPoint = "ConvertStringSidToSidW", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool ConvertStringSidToSid(string sid, out IntPtr psid);

    [LibraryImport("advapi32.dll", EntryPoint = "ConvertSidToStringSidW", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool ConvertSidToStringSid(IntPtr psid, out IntPtr str);

    [LibraryImport("advapi32.dll")]
    private static partial uint GetLengthSid(IntPtr psid);

    [LibraryImport("kernel32.dll")]
    private static partial IntPtr LocalFree(IntPtr mem);

    [LibraryImport("authz.dll", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool AuthzInitializeResourceManager(uint flags, IntPtr accessCheck, IntPtr computeGroups, IntPtr freeGroups, string name, out IntPtr resourceManager);

    [LibraryImport("authz.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool AuthzFreeResourceManager(IntPtr resourceManager);

    [LibraryImport("authz.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool AuthzInitializeContextFromSid(uint flags, byte[] userSid, IntPtr resourceManager, IntPtr expiration, Luid identifier, IntPtr dynamicGroupArgs, out IntPtr context);

    [LibraryImport("authz.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static unsafe partial bool AuthzAddSidsToContext(IntPtr context, SidAndAttributes* sids, uint sidCount, SidAndAttributes* restrictedSids, uint restrictedCount, out IntPtr newContext);

    [LibraryImport("authz.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool AuthzFreeContext(IntPtr context);

    [LibraryImport("authz.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static unsafe partial bool AuthzAccessCheck(uint flags, IntPtr context, AuthzAccessRequest* request, IntPtr auditEvent, IntPtr securityDescriptor, IntPtr optionalSds, uint optionalCount, AuthzAccessReply* reply, IntPtr results);

    [LibraryImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool OpenProcessToken(IntPtr process, uint access, out IntPtr token);

    [LibraryImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool DuplicateToken(IntPtr token, int impersonationLevel, out IntPtr duplicate);

    [LibraryImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GetTokenInformation(IntPtr token, int infoClass, IntPtr buffer, uint length, out uint returned);

    [LibraryImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static unsafe partial bool AccessCheck(IntPtr securityDescriptor, IntPtr token, uint desired, GenericMapping* mapping, byte* privileges, ref uint privilegesLength, out uint granted, [MarshalAs(UnmanagedType.Bool)] out bool status);

    [LibraryImport("kernel32.dll")]
    private static partial IntPtr GetCurrentProcess();

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool CloseHandle(IntPtr handle);

    [LibraryImport("ntdll.dll")]
    private static partial int NtQueryObject(IntPtr handle, int infoClass, IntPtr buffer, uint length, out uint returned);

    [StructLayout(LayoutKind.Sequential)]
    internal struct Luid
    {
        public uint Low;
        public int High;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct SidAndAttributes
    {
        public IntPtr Sid;
        public uint Attributes;
    }

    [StructLayout(LayoutKind.Sequential)]
    private unsafe struct ObjectTypeList
    {
        public ushort Level;
        public ushort Sbz;
        public Guid* ObjectType;
    }

    [StructLayout(LayoutKind.Sequential)]
    private unsafe struct AuthzAccessRequest
    {
        public uint DesiredAccess;
        public IntPtr PrincipalSelfSid;
        public ObjectTypeList* ObjectTypeList;
        public uint ObjectTypeListLength;
        public IntPtr OptionalArguments;
    }

    [StructLayout(LayoutKind.Sequential)]
    private unsafe struct AuthzAccessReply
    {
        public uint ResultListLength;
        public uint* GrantedAccessMask;
        public uint* SaclEvaluationResults;
        public uint* Error;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct GenericMapping
    {
        public uint Read;
        public uint Write;
        public uint Execute;
        public uint All;
    }

    internal const uint SeGroupEnabled = 0x4;
    internal const uint SeGroupUseForDenyOnly = 0x10;
    internal const uint MaximumAllowedAccess = 0x02000000;

    /// <summary>
    /// What Windows makes of an SDDL string: Canonical is its own string for the descriptor it
    /// built, or null with the Win32 error when it refused the string (ParseError) or built a
    /// descriptor it then could not print (PrintError).
    /// </summary>
    internal readonly record struct WindowsParse(string? Canonical, int ParseError, int PrintError);

    internal static WindowsParse Canonicalize(string sddl)
    {
        if (!ConvertStringSdToSd(sddl, SddlRevision1, out var sd, out _))
        {
            return new WindowsParse(null, Marshal.GetLastPInvokeError(), 0);
        }
        try
        {
            if (!ConvertSdToString(sd, SddlRevision1, AllSecurityInformation, out var str, out _))
            {
                return new WindowsParse(null, 0, Marshal.GetLastPInvokeError());
            }
            try
            {
                return new WindowsParse(Marshal.PtrToStringUni(str)!, 0, 0);
            }
            finally
            {
                LocalFree(str);
            }
        }
        finally
        {
            LocalFree(sd);
        }
    }

    /// <summary>The binary SID Windows makes of a SID string or SDDL alias, or null if it refuses it.</summary>
    internal static byte[]? SidBytes(string sid)
    {
        if (!ConvertStringSidToSid(sid, out var psid))
        {
            return null;
        }
        try
        {
            var bytes = new byte[GetLengthSid(psid)];
            Marshal.Copy(psid, bytes, 0, bytes.Length);
            return bytes;
        }
        finally
        {
            LocalFree(psid);
        }
    }

    internal static string SidString(byte[] sid)
    {
        var h = GCHandle.Alloc(sid, GCHandleType.Pinned);
        try
        {
            if (!ConvertSidToStringSid(h.AddrOfPinnedObject(), out var str))
            {
                throw new Win32Exception(Marshal.GetLastPInvokeError());
            }
            try
            {
                return Marshal.PtrToStringUni(str)!;
            }
            finally
            {
                LocalFree(str);
            }
        }
        finally
        {
            h.Free();
        }
    }

    /// <summary>
    /// An Authz resource manager that builds client contexts from arbitrary SIDs, with no
    /// account lookups, no token groups and no auditing.
    /// </summary>
    internal sealed class Authz : IDisposable
    {
        private readonly IntPtr rm;

        // Even with AUTHZ_SKIP_TOKEN_GROUPS, Authz adds groups for some users: Everyone, Authenticated
        // Users and Administrators for SYSTEM; Users for LOCAL SERVICE. So the context's user is
        // a domain SID no descriptor mentions, and every SID of the token goes in as a group.
        private static readonly byte[] NeutralUser = SidBytes("S-1-5-21-77-77-77-77")!;

        internal Authz()
        {
            if (!AuthzInitializeResourceManager(0x1 /* AUTHZ_RM_FLAG_NO_AUDIT */, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, "sddlwarden-oracle", out rm))
            {
                throw new Win32Exception(Marshal.GetLastPInvokeError());
            }
        }

        public void Dispose() => AuthzFreeResourceManager(rm);

        /// <summary>
        /// The access mask Windows grants for MAXIMUM_ALLOWED to a context holding exactly
        /// <paramref name="groups"/>, or one mask per entry of
        /// <paramref name="objectTypes"/> when it is given.
        /// </summary>
        internal unsafe uint[] MaximumAllowed(string sddl, IReadOnlyList<(byte[] Sid, bool DenyOnly)> groups,
            byte[]? principalSelf = null, IReadOnlyList<(ushort Level, Guid Type)>? objectTypes = null)
        {
            if (!ConvertStringSdToSd(sddl, SddlRevision1, out var sd, out _))
            {
                throw new Win32Exception(Marshal.GetLastPInvokeError(), "Windows refused " + sddl);
            }
            if (!AuthzInitializeContextFromSid(0x2 /* AUTHZ_SKIP_TOKEN_GROUPS */, NeutralUser, rm, IntPtr.Zero, default, IntPtr.Zero, out var baseCtx))
            {
                LocalFree(sd);
                throw new Win32Exception(Marshal.GetLastPInvokeError());
            }
            var pins = new List<GCHandle>();
            var ctx = baseCtx;
            try
            {
                if (groups.Count > 0)
                {
                    var arr = new SidAndAttributes[groups.Count];
                    for (var i = 0; i < groups.Count; i++)
                    {
                        var h = GCHandle.Alloc(groups[i].Sid, GCHandleType.Pinned);
                        pins.Add(h);
                        arr[i] = new SidAndAttributes { Sid = h.AddrOfPinnedObject(), Attributes = groups[i].DenyOnly ? SeGroupUseForDenyOnly : SeGroupEnabled };
                    }
                    fixed (SidAndAttributes* p = arr)
                    {
                        if (!AuthzAddSidsToContext(baseCtx, p, (uint)arr.Length, null, 0, out ctx))
                        {
                            ctx = baseCtx;
                            throw new Win32Exception(Marshal.GetLastPInvokeError());
                        }
                    }
                }
                var selfPtr = IntPtr.Zero;
                if (principalSelf is not null)
                {
                    var h = GCHandle.Alloc(principalSelf, GCHandleType.Pinned);
                    pins.Add(h);
                    selfPtr = h.AddrOfPinnedObject();
                }
                var n = objectTypes?.Count ?? 0;
                var guids = new Guid[Math.Max(n, 1)];
                var list = new ObjectTypeList[Math.Max(n, 1)];
                var granted = new uint[Math.Max(n, 1)];
                var errors = new uint[Math.Max(n, 1)];
                fixed (Guid* g = guids)
                fixed (ObjectTypeList* l = list)
                fixed (uint* gr = granted)
                fixed (uint* er = errors)
                {
                    for (var i = 0; i < n; i++)
                    {
                        g[i] = objectTypes![i].Type;
                        l[i] = new ObjectTypeList { Level = objectTypes[i].Level, ObjectType = g + i };
                    }
                    var request = new AuthzAccessRequest
                    {
                        DesiredAccess = MaximumAllowedAccess,
                        PrincipalSelfSid = selfPtr,
                        ObjectTypeList = n > 0 ? l : null,
                        ObjectTypeListLength = (uint)n,
                    };
                    var reply = new AuthzAccessReply
                    {
                        ResultListLength = (uint)Math.Max(n, 1),
                        GrantedAccessMask = gr,
                        Error = er,
                    };
                    if (!AuthzAccessCheck(0, ctx, &request, IntPtr.Zero, sd, IntPtr.Zero, 0, &reply, IntPtr.Zero))
                    {
                        throw new Win32Exception(Marshal.GetLastPInvokeError());
                    }
                }
                return granted;
            }
            finally
            {
                if (ctx != baseCtx)
                {
                    AuthzFreeContext(ctx);
                }
                AuthzFreeContext(baseCtx);
                foreach (var h in pins)
                {
                    h.Free();
                }
                LocalFree(sd);
            }
        }
    }

    /// <summary>This process's own token, as an impersonation token AccessCheck accepts.</summary>
    internal sealed class ProcessToken : IDisposable
    {
        private readonly IntPtr token;

        internal ProcessToken()
        {
            if (!OpenProcessToken(GetCurrentProcess(), 0x2 /* DUPLICATE */ | 0x8 /* QUERY */, out var primary))
            {
                throw new Win32Exception(Marshal.GetLastPInvokeError());
            }
            try
            {
                if (!DuplicateToken(primary, 2 /* SecurityImpersonation */, out token))
                {
                    throw new Win32Exception(Marshal.GetLastPInvokeError());
                }
            }
            finally
            {
                CloseHandle(primary);
            }
        }

        public void Dispose() => CloseHandle(token);

        /// <summary>The token's user SID and its groups, with whether each is enabled or deny-only.</summary>
        internal (string User, List<(string Sid, uint Attributes)> Groups) Identity()
        {
            var user = Query(1 /* TokenUser */, buf => SidString(ReadSid(Marshal.ReadIntPtr(buf))));
            var groups = Query(2 /* TokenGroups */, buf =>
            {
                var count = Marshal.ReadInt32(buf);
                var result = new List<(string, uint)>();
                var entry = buf + IntPtr.Size;
                for (var i = 0; i < count; i++)
                {
                    var sid = Marshal.ReadIntPtr(entry);
                    var attrs = (uint)Marshal.ReadInt32(entry + IntPtr.Size);
                    result.Add((SidString(ReadSid(sid)), attrs));
                    entry += 2 * IntPtr.Size;
                }
                return result;
            });
            return (user, groups);
        }

        private T Query<T>(int infoClass, Func<IntPtr, T> read)
        {
            GetTokenInformation(token, infoClass, IntPtr.Zero, 0, out var needed);
            var buf = Marshal.AllocHGlobal((int)needed);
            try
            {
                if (!GetTokenInformation(token, infoClass, buf, needed, out _))
                {
                    throw new Win32Exception(Marshal.GetLastPInvokeError());
                }
                return read(buf);
            }
            finally
            {
                Marshal.FreeHGlobal(buf);
            }
        }

        private static byte[] ReadSid(IntPtr psid)
        {
            var bytes = new byte[GetLengthSid(psid)];
            Marshal.Copy(psid, bytes, 0, bytes.Length);
            return bytes;
        }

        /// <summary>AccessCheck for MAXIMUM_ALLOWED with this token and the given generic mapping; 0 when denied.</summary>
        internal unsafe uint MaximumAllowed(string sddl, GenericMapping mapping)
        {
            if (!ConvertStringSdToSd(sddl, SddlRevision1, out var sd, out _))
            {
                throw new Win32Exception(Marshal.GetLastPInvokeError(), "Windows refused " + sddl);
            }
            try
            {
                var privileges = stackalloc byte[1024];
                uint length = 1024;
                if (!AccessCheck(sd, token, MaximumAllowedAccess, &mapping, privileges, ref length, out var granted, out var ok))
                {
                    throw new Win32Exception(Marshal.GetLastPInvokeError());
                }
                return ok ? granted : 0;
            }
            finally
            {
                LocalFree(sd);
            }
        }
    }

    /// <summary>The generic mapping and valid access mask the kernel holds for each object type, by type name.</summary>
    internal static Dictionary<string, (GenericMapping Mapping, uint ValidAccess)> KernelObjectTypes()
    {
        var size = 1u << 16;
        while (true)
        {
            var buf = Marshal.AllocHGlobal((int)size);
            try
            {
                var status = NtQueryObject(IntPtr.Zero, 3 /* ObjectTypesInformation */, buf, size, out var needed);
                if (status == unchecked((int)0xC0000004)) // STATUS_INFO_LENGTH_MISMATCH
                {
                    size = Math.Max(size * 2, needed);
                    continue;
                }
                if (status != 0)
                {
                    throw new Win32Exception($"NtQueryObject failed: 0x{status:x8}");
                }
                var result = new Dictionary<string, (GenericMapping, uint)>(StringComparer.Ordinal);
                var count = Marshal.ReadInt32(buf);
                var entry = buf + IntPtr.Size;
                for (var i = 0; i < count; i++)
                {
                    var nameLength = (ushort)Marshal.ReadInt16(entry);
                    var nameMax = (ushort)Marshal.ReadInt16(entry + 2);
                    var namePtr = Marshal.ReadIntPtr(entry + IntPtr.Size);
                    var name = Marshal.PtrToStringUni(namePtr, nameLength / 2);
                    var mappingOffset = 2 * IntPtr.Size + 12 * 4 + 4;
                    result[name] = (Marshal.PtrToStructure<GenericMapping>(entry + mappingOffset), (uint)Marshal.ReadInt32(entry + mappingOffset + 16));
                    var structSize = 2 * IntPtr.Size + 12 * 4 + 4 + 16 + 4 + 4 + 12;
                    var next = (long)entry + structSize + nameMax;
                    next = (next + IntPtr.Size - 1) & ~((long)IntPtr.Size - 1);
                    entry = checked((IntPtr)next);
                }
                return result;
            }
            finally
            {
                Marshal.FreeHGlobal(buf);
            }
        }
    }

    [LibraryImport("advapi32.dll", EntryPoint = "SetFileSecurityW", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool SetFileSecurity(string path, uint securityInformation, IntPtr sd);

    [LibraryImport("advapi32.dll", EntryPoint = "GetFileSecurityW", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GetFileSecurity(string path, uint securityInformation, IntPtr sd, uint length, out uint needed);

    [LibraryImport("advapi32.dll", EntryPoint = "RegCreateKeyExW", StringMarshalling = StringMarshalling.Utf16)]
    private static partial int RegCreateKeyEx(IntPtr key, string subKey, uint reserved, string? cls, uint options, uint access, IntPtr security, out IntPtr result, out uint disposition);

    [LibraryImport("advapi32.dll", EntryPoint = "RegDeleteKeyW", StringMarshalling = StringMarshalling.Utf16)]
    private static partial int RegDeleteKey(IntPtr key, string subKey);

    [LibraryImport("advapi32.dll")]
    private static partial int RegCloseKey(IntPtr key);

    [LibraryImport("advapi32.dll")]
    private static partial int RegSetKeySecurity(IntPtr key, uint securityInformation, IntPtr sd);

    [LibraryImport("advapi32.dll")]
    private static partial int RegGetKeySecurity(IntPtr key, uint securityInformation, IntPtr sd, ref uint length);

    private const uint DaclSecurityInformation = 0x4;

    private static string DaclString(IntPtr sd)
    {
        if (!ConvertSdToString(sd, SddlRevision1, DaclSecurityInformation, out var str, out _))
        {
            throw new Win32Exception(Marshal.GetLastPInvokeError());
        }
        try
        {
            return Marshal.PtrToStringUni(str)!;
        }
        finally
        {
            LocalFree(str);
        }
    }

    /// <summary>Sets a DACL on a file with SetFileSecurityW and returns the DACL Windows stored.</summary>
    internal static string AssignToFile(string path, string sddl)
    {
        if (!ConvertStringSdToSd(sddl, SddlRevision1, out var sd, out _))
        {
            throw new Win32Exception(Marshal.GetLastPInvokeError(), "Windows refused " + sddl);
        }
        try
        {
            if (!SetFileSecurity(path, DaclSecurityInformation, sd))
            {
                throw new Win32Exception(Marshal.GetLastPInvokeError());
            }
        }
        finally
        {
            LocalFree(sd);
        }
        GetFileSecurity(path, DaclSecurityInformation, IntPtr.Zero, 0, out var needed);
        var buf = Marshal.AllocHGlobal((int)needed);
        try
        {
            if (!GetFileSecurity(path, DaclSecurityInformation, buf, needed, out _))
            {
                throw new Win32Exception(Marshal.GetLastPInvokeError());
            }
            return DaclString(buf);
        }
        finally
        {
            Marshal.FreeHGlobal(buf);
        }
    }

    /// <summary>A volatile key under HKEY_CURRENT_USER, deleted on dispose.</summary>
    internal sealed class ScratchKey : IDisposable
    {
        private static readonly IntPtr CurrentUser = unchecked((IntPtr)(int)0x80000001);
        private readonly string name = @"Software\sddlwarden-oracle-" + Guid.NewGuid().ToString("N");
        private readonly IntPtr key;

        internal ScratchKey()
        {
            var rc = RegCreateKeyEx(CurrentUser, name, 0, null, 0x1 /* REG_OPTION_VOLATILE */, 0x20019 | 0x40000 | 0x10000, IntPtr.Zero, out key, out _);
            if (rc != 0)
            {
                throw new Win32Exception(rc);
            }
        }

        public void Dispose()
        {
            _ = RegCloseKey(key);
            _ = RegDeleteKey(CurrentUser, name);
        }

        /// <summary>Sets a DACL with RegSetKeySecurity and returns the DACL Windows stored.</summary>
        internal string Assign(string sddl)
        {
            if (!ConvertStringSdToSd(sddl, SddlRevision1, out var sd, out _))
            {
                throw new Win32Exception(Marshal.GetLastPInvokeError(), "Windows refused " + sddl);
            }
            try
            {
                var rc = RegSetKeySecurity(key, DaclSecurityInformation, sd);
                if (rc != 0)
                {
                    throw new Win32Exception(rc);
                }
            }
            finally
            {
                LocalFree(sd);
            }
            uint length = 0;
            RegGetKeySecurity(key, DaclSecurityInformation, IntPtr.Zero, ref length);
            var buf = Marshal.AllocHGlobal((int)length);
            try
            {
                var rc = RegGetKeySecurity(key, DaclSecurityInformation, buf, ref length);
                if (rc != 0)
                {
                    throw new Win32Exception(rc);
                }
                return DaclString(buf);
            }
            finally
            {
                Marshal.FreeHGlobal(buf);
            }
        }
    }
}
