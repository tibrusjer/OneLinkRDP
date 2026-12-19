using System;
using System.Collections.Generic;
using System.IO;
using System.Runtime.Serialization;
using System.Runtime.Serialization.Json;

namespace SecureRdpManager
{
    /// <summary>A computer this PC has controlled (recent) or that the user starred (favorite).</summary>
    [DataContract]
    public class AddressBookEntry
    {
        /// <summary>9 digits, no spaces.</summary>
        [DataMember] public string PartnerId { get; set; }
        /// <summary>The user's name for it, or the remote PC's computer name until renamed.</summary>
        [DataMember] public string Name { get; set; }
        [DataMember] public DateTime LastConnectedUtc { get; set; }
        [DataMember] public bool Favorite { get; set; }
        /// <summary>True once the user renamed it, so the remote computer name no longer overwrites it.</summary>
        [DataMember] public bool NameSetByUser { get; set; }
        /// <summary>The PC's network adapter MACs, sent by the host after login, for Wake-on-LAN.</summary>
        [DataMember] public List<string> MacAddresses { get; set; }

        public bool CanWake { get { return MacAddresses != null && MacAddresses.Count > 0; } }

        public string DisplayId { get { return RemoteProtocol.FormatPartnerId(PartnerId); } }

        public string DisplayName
        {
            get { return string.IsNullOrWhiteSpace(Name) ? DisplayId : Name; }
        }
    }

    /// <summary>
    /// Recent and favorite partner PCs, in %AppData%\OneLinkRDP\addressbook.json. Holds no secrets: a saved
    /// unattended password lives in Windows Credential Manager (see CredentialVault.SaveOneLinkPassword).
    /// </summary>
    public class AddressBookStore
    {
        /// <summary>How many non-favorite recents to keep.</summary>
        public const int MaxRecents = 20;
        public const int MaxNameLength = 64;

        private readonly string _filePath;

        public AddressBookStore() : this(DefaultFilePath()) { }

        public AddressBookStore(string filePath)
        {
            _filePath = filePath;
        }

        public static string DefaultFilePath()
        {
            string appData = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
            return Path.Combine(Path.Combine(appData, "OneLinkRDP"), "addressbook.json");
        }

        public List<AddressBookEntry> Load()
        {
            try
            {
                if (!File.Exists(_filePath)) return new List<AddressBookEntry>();
                var serializer = new DataContractJsonSerializer(typeof(List<AddressBookEntry>));
                using (var fs = File.OpenRead(_filePath))
                {
                    var list = serializer.ReadObject(fs) as List<AddressBookEntry> ?? new List<AddressBookEntry>();
                    list.RemoveAll(e => e == null || RemoteProtocol.NormalizeDigits(e.PartnerId).Length != 9);
                    foreach (var e in list) e.PartnerId = RemoteProtocol.NormalizeDigits(e.PartnerId);
                    Sort(list);
                    return list;
                }
            }
            catch { return new List<AddressBookEntry>(); }
        }

        public void Save(List<AddressBookEntry> entries)
        {
            try
            {
                string dir = Path.GetDirectoryName(_filePath);
                if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
                var serializer = new DataContractJsonSerializer(typeof(List<AddressBookEntry>));
                byte[] bytes;
                using (var ms = new MemoryStream())
                {
                    serializer.WriteObject(ms, entries ?? new List<AddressBookEntry>());
                    bytes = ms.ToArray();
                }
                string tmp = _filePath + ".tmp";
                File.WriteAllBytes(tmp, bytes);
                if (File.Exists(_filePath)) File.Replace(tmp, _filePath, null);
                else File.Move(tmp, _filePath);
            }
            catch { }
        }

        public static AddressBookEntry Find(List<AddressBookEntry> entries, string partnerId)
        {
            string id = RemoteProtocol.NormalizeDigits(partnerId);
            return entries.Find(e => e.PartnerId == id);
        }

        /// <summary>
        /// Records a successful connection: moves the PC to the top of the recents, and names it after the remote
        /// computer unless the user renamed it. Drops the oldest non-favorites beyond <see cref="MaxRecents"/>.
        /// </summary>
        public static AddressBookEntry RecordConnection(List<AddressBookEntry> entries, string partnerId, string remoteComputerName, DateTime nowUtc)
        {
            string id = RemoteProtocol.NormalizeDigits(partnerId);
            if (id.Length != 9) throw new ArgumentException("Partner ID must be 9 digits.");
            AddressBookEntry e = Find(entries, id);
            if (e == null)
            {
                e = new AddressBookEntry { PartnerId = id };
                entries.Add(e);
            }
            e.LastConnectedUtc = nowUtc;
            string remoteName = CleanName(remoteComputerName);
            if (!e.NameSetByUser && remoteName != null) e.Name = remoteName;

            Sort(entries);
            int recents = 0;
            for (int i = 0; i < entries.Count; i++)
            {
                if (entries[i].Favorite) continue;
                if (++recents > MaxRecents) { entries.RemoveAt(i); i--; }
            }
            return e;
        }

        public static void Rename(AddressBookEntry e, string name)
        {
            string clean = CleanName(name);
            e.Name = clean;
            e.NameSetByUser = clean != null;
        }

        /// <summary>Favorites first, then most recently used.</summary>
        public static void Sort(List<AddressBookEntry> entries)
        {
            entries.Sort((a, b) =>
            {
                if (a.Favorite != b.Favorite) return a.Favorite ? -1 : 1;
                return b.LastConnectedUtc.CompareTo(a.LastConnectedUtc);
            });
        }

        private static string CleanName(string name)
        {
            if (string.IsNullOrWhiteSpace(name)) return null;
            var sb = new System.Text.StringBuilder();
            foreach (char c in name.Trim()) if (!char.IsControl(c)) sb.Append(c);
            string s = sb.ToString().Trim();
            if (s.Length > MaxNameLength) s = s.Substring(0, MaxNameLength);
            return s.Length == 0 ? null : s;
        }
    }
}
