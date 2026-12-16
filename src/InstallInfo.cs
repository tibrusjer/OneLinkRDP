using System;
using System.Diagnostics;
using System.IO;
using Microsoft.Win32;

namespace SecureRdpManager
{
    /// <summary>
    /// Knows whether OneLink runs from the per-user installer location
    /// (%LocalAppData%\Programs\OneLink) or as a portable exe, and keeps the
    /// installer's "Apps &amp; features" entry in step after an in-app update.
    /// </summary>
    public static class InstallInfo
    {
        /// <summary>Must match AppId in installer\OneLink.iss (without the doubled brace).</summary>
        public const string InstallerAppId = "{6F1D3C52-8B7E-4C1A-9E35-2B0D7A4F9C61}";
        public const string InstallFolderName = "OneLink";

        public static string UninstallKeyPath
        {
            get { return @"Software\Microsoft\Windows\CurrentVersion\Uninstall\" + InstallerAppId + "_is1"; }
        }

        public static string DefaultInstallDir(string localAppData)
        {
            return Path.Combine(Path.Combine(localAppData, "Programs"), InstallFolderName);
        }

        /// <summary>True when exePath sits directly in the installer's default folder.</summary>
        public static bool IsInstalledPath(string exePath, string localAppData)
        {
            if (string.IsNullOrWhiteSpace(exePath) || string.IsNullOrWhiteSpace(localAppData))
                return false;
            try
            {
                string dir = Path.GetFullPath(Path.GetDirectoryName(exePath)).TrimEnd('\\', '/');
                string expected = Path.GetFullPath(DefaultInstallDir(localAppData)).TrimEnd('\\', '/');
                return string.Equals(dir, expected, StringComparison.OrdinalIgnoreCase);
            }
            catch
            {
                return false;
            }
        }

        /// <summary>
        /// True when the installer registered OneLink for this user and the running exe is
        /// the installed copy (the user may also have picked a custom folder).
        /// </summary>
        public static bool IsRunningInstalledCopy()
        {
            try
            {
                string exe = Process.GetCurrentProcess().MainModule.FileName;
                string localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
                using (var key = Registry.CurrentUser.OpenSubKey(UninstallKeyPath, false))
                {
                    if (key != null)
                    {
                        string location = key.GetValue("InstallLocation") as string;
                        if (!string.IsNullOrWhiteSpace(location))
                        {
                            string a = Path.GetFullPath(location).TrimEnd('\\', '/');
                            string b = Path.GetFullPath(Path.GetDirectoryName(exe)).TrimEnd('\\', '/');
                            if (string.Equals(a, b, StringComparison.OrdinalIgnoreCase))
                                return true;
                        }
                    }
                }
                return IsInstalledPath(exe, localAppData);
            }
            catch
            {
                return false;
            }
        }

        /// <summary>
        /// The in-app updater replaces OneLinkRDP.exe in place, so the version shown under
        /// "Apps &amp; features" would go stale. Refresh it on startup. Best effort.
        /// </summary>
        public static void SyncInstalledVersion(string currentVersion)
        {
            try
            {
                if (!IsRunningInstalledCopy())
                    return;
                using (var key = Registry.CurrentUser.OpenSubKey(UninstallKeyPath, true))
                {
                    if (key == null)
                        return;
                    string shown = key.GetValue("DisplayVersion") as string;
                    if (!string.Equals(shown, currentVersion, StringComparison.Ordinal))
                        key.SetValue("DisplayVersion", currentVersion, RegistryValueKind.String);
                }
            }
            catch
            {
            }
        }
    }
}
