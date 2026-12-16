using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Text;

namespace SecureRdpManager
{
    /// <summary>
    /// Stores and manages RDP credentials strictly inside Windows Credential Manager (DPAPI encrypted),
    /// using the native TERMSRV/&lt;host&gt; target format recognized by mstsc.exe.
    /// No password is ever written to disk in plaintext or stored in app profile JSON.
    /// </summary>
    public static class CredentialVault
    {
        private const uint CRED_TYPE_GENERIC = 1;
        private const uint CRED_TYPE_DOMAIN_PASSWORD = 2;
        private const uint CRED_PERSIST_LOCAL_MACHINE = 2;

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct CREDENTIAL
        {
            public uint Flags;
            public uint Type;
            public string TargetName;
            public string Comment;
            public System.Runtime.InteropServices.ComTypes.FILETIME LastWritten;
            public uint CredentialBlobSize;
            public IntPtr CredentialBlob;
            public uint Persist;
            public uint AttributeCount;
            public IntPtr Attributes;
            public string TargetAlias;
            public string UserName;
        }

        [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern bool CredWriteW([In] ref CREDENTIAL userCredential, [In] uint flags);

        [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern bool CredReadW(string target, uint type, uint reservedFlag, out IntPtr credentialPtr);

        [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern bool CredDeleteW(string target, uint type, uint flags);

        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern void CredFree([In] IntPtr buffer);

        public static string BuildTargetName(string host)
        {
            if (string.IsNullOrWhiteSpace(host))
                throw new ArgumentException("Host cannot be empty.");
            return "TERMSRV/" + host.Trim();
        }

        public static bool HasSavedCredential(string host, out string savedUsername)
        {
            savedUsername = null;
            if (string.IsNullOrWhiteSpace(host))
                return false;

            string target = BuildTargetName(host);
            // mstsc.exe "Remember me" stores TERMSRV/<host> as CRED_TYPE_GENERIC or CRED_TYPE_DOMAIN_PASSWORD
            uint[] typesToCheck = new[] { CRED_TYPE_GENERIC, CRED_TYPE_DOMAIN_PASSWORD };
            foreach (uint credType in typesToCheck)
            {
                IntPtr credPtr = IntPtr.Zero;
                try
                {
                    if (CredReadW(target, credType, 0, out credPtr))
                    {
                        CREDENTIAL cred = (CREDENTIAL)Marshal.PtrToStructure(credPtr, typeof(CREDENTIAL));
                        savedUsername = cred.UserName;
                        return true;
                    }
                }
                finally
                {
                    if (credPtr != IntPtr.Zero)
                        CredFree(credPtr);
                }
            }
            return false;
        }

        public static void SaveCredential(string host, string username, string password)
        {
            if (string.IsNullOrWhiteSpace(host))
                throw new ArgumentException("Host is required before saving credentials.");
            if (string.IsNullOrWhiteSpace(username))
                throw new ArgumentException("Username is required to save credentials.");
            if (string.IsNullOrEmpty(password))
                throw new ArgumentException("Password cannot be empty.");

            string target = BuildTargetName(host);
            byte[] secretBytes = Encoding.Unicode.GetBytes(password);
            int blobSize = secretBytes.Length;
            IntPtr secretPtr = IntPtr.Zero;

            try
            {
                secretPtr = Marshal.AllocHGlobal(blobSize);
                Marshal.Copy(secretBytes, 0, secretPtr, blobSize);

                var credential = new CREDENTIAL
                {
                    Type = CRED_TYPE_GENERIC,
                    TargetName = target,
                    UserName = username.Trim(),
                    CredentialBlob = secretPtr,
                    CredentialBlobSize = (uint)blobSize,
                    Persist = CRED_PERSIST_LOCAL_MACHINE,
                    Comment = "Saved by Secure RDP Manager (Windows DPAPI protected)"
                };

                if (!CredWriteW(ref credential, 0))
                {
                    int err = Marshal.GetLastWin32Error();
                    throw new Win32Exception(err, "Failed to save credential to Windows Credential Manager.");
                }
            }
            finally
            {
                Array.Clear(secretBytes, 0, blobSize);
                if (secretPtr != IntPtr.Zero)
                {
                    // Zero unmanaged memory before freeing
                    for (int i = 0; i < blobSize; i++)
                        Marshal.WriteByte(secretPtr, i, 0);
                    Marshal.FreeHGlobal(secretPtr);
                }
            }
        }

        // ---------------------------------------------------------------- OneLink unattended passwords

        private static string OneLinkTarget(string partnerId)
        {
            string id = RemoteProtocol.NormalizeDigits(partnerId);
            if (id.Length != 9) throw new ArgumentException("Partner ID must be 9 digits.");
            return "OneLink/" + id;
        }

        /// <summary>Remembers a partner PC's unattended password in Windows Credential Manager (this user only).</summary>
        public static void SaveOneLinkPassword(string partnerId, string password)
        {
            if (string.IsNullOrEmpty(password)) throw new ArgumentException("Password cannot be empty.");
            byte[] secret = Encoding.Unicode.GetBytes(password);
            IntPtr ptr = IntPtr.Zero;
            try
            {
                ptr = Marshal.AllocHGlobal(secret.Length);
                Marshal.Copy(secret, 0, ptr, secret.Length);
                var credential = new CREDENTIAL
                {
                    Type = CRED_TYPE_GENERIC,
                    TargetName = OneLinkTarget(partnerId),
                    UserName = "OneLink",
                    CredentialBlob = ptr,
                    CredentialBlobSize = (uint)secret.Length,
                    Persist = CRED_PERSIST_LOCAL_MACHINE,
                    Comment = "OneLink unattended access password"
                };
                if (!CredWriteW(ref credential, 0))
                    throw new Win32Exception(Marshal.GetLastWin32Error(), "Failed to save the password to Windows Credential Manager.");
            }
            finally
            {
                if (ptr != IntPtr.Zero)
                {
                    for (int i = 0; i < secret.Length; i++) Marshal.WriteByte(ptr, i, 0);
                    Marshal.FreeHGlobal(ptr);
                }
                Array.Clear(secret, 0, secret.Length);
            }
        }

        public static bool TryGetOneLinkPassword(string partnerId, out string password)
        {
            password = null;
            IntPtr credPtr = IntPtr.Zero;
            try
            {
                if (!CredReadW(OneLinkTarget(partnerId), CRED_TYPE_GENERIC, 0, out credPtr)) return false;
                CREDENTIAL cred = (CREDENTIAL)Marshal.PtrToStructure(credPtr, typeof(CREDENTIAL));
                if (cred.CredentialBlob == IntPtr.Zero || cred.CredentialBlobSize == 0) return false;
                password = Marshal.PtrToStringUni(cred.CredentialBlob, (int)cred.CredentialBlobSize / 2);
                return !string.IsNullOrEmpty(password);
            }
            catch { return false; }
            finally
            {
                if (credPtr != IntPtr.Zero) CredFree(credPtr);
            }
        }

        public static bool HasOneLinkPassword(string partnerId)
        {
            string unused;
            return TryGetOneLinkPassword(partnerId, out unused);
        }

        public static void DeleteOneLinkPassword(string partnerId)
        {
            try { CredDeleteW(OneLinkTarget(partnerId), CRED_TYPE_GENERIC, 0); } catch { }
        }

        public static bool DeleteCredential(string host)
        {
            if (string.IsNullOrWhiteSpace(host))
                return false;

            string target = BuildTargetName(host);
            bool deletedGeneric = CredDeleteW(target, CRED_TYPE_GENERIC, 0);
            bool deletedDomain = CredDeleteW(target, CRED_TYPE_DOMAIN_PASSWORD, 0);
            return deletedGeneric || deletedDomain;
        }
    }
}
