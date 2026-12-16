using System;
using System.Collections.Generic;
using System.IO;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32;

namespace SecureRdpManager
{
    /// <summary>
    /// Remote system info: the viewer asks (command 0x25) and the host answers with packet 37, a list of
    /// "label TAB value" lines: Windows version, uptime, CPU, memory, disks, network, OneLink version.
    /// </summary>
    public static class SystemInfo
    {
        public const int MaxPayloadBytes = 8 * 1024;

        public static byte[] Encode(IList<KeyValuePair<string, string>> items)
        {
            var sb = new StringBuilder();
            foreach (var kv in items)
            {
                if (string.IsNullOrEmpty(kv.Key) || kv.Value == null) continue;
                string line = Clean(kv.Key) + "\t" + Clean(kv.Value) + "\n";
                if (Encoding.UTF8.GetByteCount(sb.ToString() + line) > MaxPayloadBytes) break;
                sb.Append(line);
            }
            return Encoding.UTF8.GetBytes(sb.ToString());
        }

        public static List<KeyValuePair<string, string>> Decode(byte[] payload)
        {
            var list = new List<KeyValuePair<string, string>>();
            if (payload == null || payload.Length == 0 || payload.Length > MaxPayloadBytes) return list;
            foreach (string line in Encoding.UTF8.GetString(payload).Split('\n'))
            {
                int tab = line.IndexOf('\t');
                if (tab <= 0) continue;
                list.Add(new KeyValuePair<string, string>(Clean(line.Substring(0, tab)), Clean(line.Substring(tab + 1))));
            }
            return list;
        }

        private static string Clean(string s)
        {
            var sb = new StringBuilder(s.Length);
            foreach (char c in s) if (!char.IsControl(c)) sb.Append(c);
            string r = sb.ToString().Trim();
            return r.Length > 300 ? r.Substring(0, 300) : r;
        }

        public static string FormatBytes(double bytes)
        {
            string[] units = { "B", "KB", "MB", "GB", "TB" };
            int u = 0;
            while (bytes >= 1024 && u < units.Length - 1) { bytes /= 1024; u++; }
            // Invariant: the UI is English, so "1.5 KB" also on a Norwegian or German Windows (not "1,5 KB").
            return bytes.ToString(u == 0 ? "0" : "0.0", System.Globalization.CultureInfo.InvariantCulture) + " " + units[u];
        }

        public static string FormatUptime(TimeSpan t)
        {
            if (t.TotalDays >= 1) return string.Format("{0} d {1} h", (int)t.TotalDays, t.Hours);
            if (t.TotalHours >= 1) return string.Format("{0} h {1} min", (int)t.TotalHours, t.Minutes);
            return string.Format("{0} min", Math.Max(0, (int)t.TotalMinutes));
        }

        /// <summary>Collects this PC's info. Every part is best effort: what can't be read is left out.</summary>
        public static List<KeyValuePair<string, string>> Collect()
        {
            var items = new List<KeyValuePair<string, string>>();
            Action<string, Func<string>> add = (label, get) =>
            {
                try
                {
                    string v = get();
                    if (!string.IsNullOrWhiteSpace(v)) items.Add(new KeyValuePair<string, string>(label, v));
                }
                catch { }
            };

            add("Computer name", () => Environment.MachineName);
            add("Signed-in user", ConsoleUserName);
            add("Windows", WindowsVersion);
            add("Up since last restart", () => FormatUptime(TimeSpan.FromMilliseconds(GetTickCount64())));
            add("Processor", () =>
            {
                string name = RegistryString(@"HARDWARE\DESCRIPTION\System\CentralProcessor\0", "ProcessorNameString");
                return (string.IsNullOrWhiteSpace(name) ? "" : name.Trim() + ", ") + Environment.ProcessorCount + " logical cores";
            });
            add("Memory", () =>
            {
                var m = new MEMORYSTATUSEX();
                m.dwLength = (uint)Marshal.SizeOf(typeof(MEMORYSTATUSEX));
                if (!GlobalMemoryStatusEx(ref m)) return null;
                return FormatBytes(m.ullAvailPhys) + " free of " + FormatBytes(m.ullTotalPhys) + " (" + m.dwMemoryLoad + "% in use)";
            });
            try
            {
                foreach (DriveInfo d in DriveInfo.GetDrives())
                {
                    if (d.DriveType != DriveType.Fixed) continue;
                    DriveInfo drive = d;
                    add("Disk " + drive.Name.TrimEnd('\\'), () => drive.IsReady
                        ? FormatBytes(drive.AvailableFreeSpace) + " free of " + FormatBytes(drive.TotalSize) +
                          (string.IsNullOrWhiteSpace(drive.VolumeLabel) ? "" : " (" + drive.VolumeLabel + ")")
                        : null);
                }
            }
            catch { }
            add("Local IP addresses", () =>
            {
                var ips = new List<string>();
                foreach (NetworkInterface nic in NetworkInterface.GetAllNetworkInterfaces())
                {
                    if (nic.OperationalStatus != OperationalStatus.Up || nic.NetworkInterfaceType == NetworkInterfaceType.Loopback) continue;
                    foreach (UnicastIPAddressInformation ua in nic.GetIPProperties().UnicastAddresses)
                        if (ua.Address.AddressFamily == AddressFamily.InterNetwork) ips.Add(ua.Address.ToString());
                }
                return string.Join(", ", ips.ToArray());
            });
            add("Network adapters (Wake-on-LAN)", () => string.Join(", ", WakeOnLan.GetLocalMacs().ToArray()));
            add("OneLink version", () => AppVersion.Current);
            return items;
        }

        private static string WindowsVersion()
        {
            const string key = @"SOFTWARE\Microsoft\Windows NT\CurrentVersion";
            string product = RegistryString(key, "ProductName");
            if (string.IsNullOrWhiteSpace(product)) return Environment.OSVersion.VersionString;
            string build = RegistryString(key, "CurrentBuild");
            int buildNo;
            // Windows 11 still says "Windows 10" in ProductName; build 22000+ is Windows 11.
            if (int.TryParse(build, out buildNo) && buildNo >= 22000) product = product.Replace("Windows 10", "Windows 11");
            string display = RegistryString(key, "DisplayVersion");
            string ubr = RegistryString(key, "UBR");
            return product + (string.IsNullOrWhiteSpace(display) ? "" : " " + display) +
                   (string.IsNullOrWhiteSpace(build) ? "" : " (build " + build + (string.IsNullOrWhiteSpace(ubr) ? "" : "." + ubr) + ")") +
                   (Environment.Is64BitOperatingSystem ? ", 64-bit" : ", 32-bit");
        }

        private static string RegistryString(string path, string name)
        {
            try
            {
                using (var k = Registry.LocalMachine.OpenSubKey(path))
                {
                    object v = k == null ? null : k.GetValue(name);
                    return v == null ? null : v.ToString();
                }
            }
            catch { return null; }
        }

        /// <summary>User signed in at the console (works from the SYSTEM agent too), or null at the sign-in screen.</summary>
        private static string ConsoleUserName()
        {
            uint session = WTSGetActiveConsoleSessionId();
            if (session == 0xFFFFFFFF) return null;
            IntPtr buf; uint len;
            string user = null, domain = null;
            if (WTSQuerySessionInformation(IntPtr.Zero, session, 5 /* WTSUserName */, out buf, out len))
            {
                user = Marshal.PtrToStringUni(buf);
                WTSFreeMemory(buf);
            }
            if (string.IsNullOrEmpty(user)) return "Nobody (sign-in screen)";
            if (WTSQuerySessionInformation(IntPtr.Zero, session, 7 /* WTSDomainName */, out buf, out len))
            {
                domain = Marshal.PtrToStringUni(buf);
                WTSFreeMemory(buf);
            }
            return string.IsNullOrEmpty(domain) || string.Equals(domain, Environment.MachineName, StringComparison.OrdinalIgnoreCase)
                ? user : domain + "\\" + user;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct MEMORYSTATUSEX
        {
            public uint dwLength;
            public uint dwMemoryLoad;
            public ulong ullTotalPhys;
            public ulong ullAvailPhys;
            public ulong ullTotalPageFile;
            public ulong ullAvailPageFile;
            public ulong ullTotalVirtual;
            public ulong ullAvailVirtual;
            public ulong ullAvailExtendedVirtual;
        }

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool GlobalMemoryStatusEx(ref MEMORYSTATUSEX buffer);

        [DllImport("kernel32.dll")]
        private static extern ulong GetTickCount64();

        [DllImport("kernel32.dll")]
        private static extern uint WTSGetActiveConsoleSessionId();

        [DllImport("wtsapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern bool WTSQuerySessionInformation(IntPtr server, uint sessionId, int infoClass, out IntPtr buffer, out uint bytes);

        [DllImport("wtsapi32.dll")]
        private static extern void WTSFreeMemory(IntPtr memory);
    }
}
