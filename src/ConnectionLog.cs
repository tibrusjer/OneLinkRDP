using System;
using System.Collections.Generic;
using System.IO;
using System.Text;
using System.Web.Script.Serialization;

namespace SecureRdpManager
{
    /// <summary>One line of the connection history.</summary>
    public sealed class ConnectionLogEntry
    {
        public DateTime Utc;
        /// <summary>"in" = someone controlled this PC, "out" = this PC controlled another.</summary>
        public string Direction;
        /// <summary>Partner ID (outgoing) or the viewer's name (incoming).</summary>
        public string Peer;
        /// <summary>"pin", "password" or "".</summary>
        public string Via;
        /// <summary>"connected", "ended", "wrong-credential", "declined", "restart".</summary>
        public string Event;
        public int Seconds;

        public string Describe()
        {
            string who = string.IsNullOrEmpty(Peer) ? "unknown" : Peer;
            string via = Via == "password" ? " with the unattended password" : Via == "pin" ? " with the PIN" : "";
            bool incoming = Direction == "in";
            switch (Event)
            {
                case "connected": return incoming ? who + " connected to this PC" + via : "Connected to " + who + via;
                case "ended": return (incoming ? who + "'s session ended" : "Session with " + who + " ended") + (Seconds > 0 ? " after " + FormatDuration(Seconds) : "");
                case "wrong-credential": return "Blocked a wrong " + (Via == "password" ? "unattended password" : "PIN");
                case "declined": return "Declined " + who;
                case "restart": return who + " restarted this PC";
                default: return Event ?? "";
            }
        }

        public static string FormatDuration(int seconds)
        {
            if (seconds < 60) return seconds + " s";
            if (seconds < 3600) return (seconds / 60) + " min";
            return (seconds / 3600) + " h " + ((seconds % 3600) / 60) + " min";
        }
    }

    /// <summary>
    /// Append-only JSON-lines history. The OneLink window keeps one per user (%AppData%\OneLinkRDP\connections.log);
    /// the unattended host writes its own next to its config (Program Files\OneLink\sessions.log), which users can
    /// read but only SYSTEM and administrators can change.
    /// </summary>
    public static class ConnectionLog
    {
        public const long MaxBytes = 512 * 1024;
        private static readonly object Gate = new object();

        public static string UserLogPath
        {
            get
            {
                string appData = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
                return Path.Combine(Path.Combine(appData, "OneLinkRDP"), "connections.log");
            }
        }

        public static string UnattendedLogPath
        {
            get { return Path.Combine(UnattendedConfig.Folder, "sessions.log"); }
        }

        public static void Append(string path, ConnectionLogEntry e)
        {
            try
            {
                var d = new Dictionary<string, object>();
                d["t"] = e.Utc.ToUniversalTime().ToString("o");
                d["dir"] = e.Direction ?? "";
                d["peer"] = e.Peer ?? "";
                d["via"] = e.Via ?? "";
                d["ev"] = e.Event ?? "";
                if (e.Seconds > 0) d["s"] = e.Seconds;
                string line = new JavaScriptSerializer().Serialize(d) + "\n";
                lock (Gate)
                {
                    string dir = Path.GetDirectoryName(path);
                    if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
                    var fi = new FileInfo(path);
                    if (fi.Exists && fi.Length > MaxBytes)
                    {
                        // Keep the newer half
                        string[] lines = File.ReadAllLines(path, Encoding.UTF8);
                        var keep = new List<string>();
                        for (int i = lines.Length / 2; i < lines.Length; i++) keep.Add(lines[i]);
                        File.WriteAllLines(path, keep.ToArray(), new UTF8Encoding(false));
                    }
                    File.AppendAllText(path, line, new UTF8Encoding(false));
                }
            }
            catch { }
        }

        /// <summary>Newest first, at most <paramref name="max"/> entries. Bad lines are skipped.</summary>
        public static List<ConnectionLogEntry> Read(string path, int max)
        {
            var result = new List<ConnectionLogEntry>();
            try
            {
                if (!File.Exists(path)) return result;
                string[] lines;
                using (var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
                using (var sr = new StreamReader(fs, Encoding.UTF8))
                    lines = sr.ReadToEnd().Split('\n');
                var json = new JavaScriptSerializer();
                for (int i = lines.Length - 1; i >= 0 && result.Count < max; i--)
                {
                    string l = lines[i].Trim();
                    if (l.Length == 0) continue;
                    try
                    {
                        var d = json.DeserializeObject(l) as Dictionary<string, object>;
                        if (d == null) continue;
                        DateTime t;
                        if (!DateTime.TryParse(AgentProtocol.Str(d, "t"), null, System.Globalization.DateTimeStyles.RoundtripKind, out t)) continue;
                        result.Add(new ConnectionLogEntry
                        {
                            Utc = t.ToUniversalTime(),
                            Direction = AgentProtocol.Str(d, "dir"),
                            Peer = AgentProtocol.Str(d, "peer"),
                            Via = AgentProtocol.Str(d, "via"),
                            Event = AgentProtocol.Str(d, "ev"),
                            Seconds = (int)AgentProtocol.Long(d, "s")
                        });
                    }
                    catch { }
                }
            }
            catch { }
            return result;
        }

        /// <summary>Both histories merged, newest first.</summary>
        public static List<ConnectionLogEntry> ReadAll(int max)
        {
            var all = Read(UserLogPath, max);
            all.AddRange(Read(UnattendedLogPath, max));
            all.Sort((a, b) => b.Utc.CompareTo(a.Utc));
            if (all.Count > max) all.RemoveRange(max, all.Count - max);
            return all;
        }
    }
}
