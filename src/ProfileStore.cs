using System;
using System.Collections.Generic;
using System.IO;
using System.Runtime.Serialization;
using System.Runtime.Serialization.Json;
using System.Text;

namespace SecureRdpManager
{
    [DataContract]
    public class AppSettings
    {
        [DataMember]
        public string RememberedShareName { get; set; }

        [DataMember]
        public string UpdateFeedUrl { get; set; }

        [DataMember]
        public bool AutoCheckUpdates { get; set; }

        [DataMember]
        public string RelayServerUrl { get; set; }

        [DataMember]
        public string RelaySecret { get; set; }

        [DataMember]
        public bool? AutoStartInternetShare { get; set; }

        [DataMember]
        public string PartnerId { get; set; }

        [DataMember]
        public bool? RequireConsentPrompt { get; set; }

        /// <summary>
        /// True once the user ticked or cleared "Ask my permission" themselves. Before 0.0.12 the box was ticked by
        /// default, so a saved true without this flag is the old default: a viewer with the ID and PIN gets in
        /// without anyone at the host having to approve.
        /// </summary>
        [DataMember]
        public bool? ConsentPromptSetByUser { get; set; }

        /// <summary>Whether someone at this PC must approve each incoming session (off unless the user turned it on).</summary>
        public bool AsksConsent
        {
            get { return RequireConsentPrompt == true && ConsentPromptSetByUser == true; }
        }

        /// <summary>
        /// false = show the first-run welcome; true = done. null (settings from before 0.0.9)
        /// means an existing user, who doesn't need the welcome.
        /// </summary>
        [DataMember]
        public bool? WelcomeCompleted { get; set; }

        /// <summary>Host a relay inside the app ("Host a Relay on This PC"); started with the app while true.</summary>
        [DataMember]
        public bool? SelfHostRelay { get; set; }

        [DataMember]
        public int? SelfHostPort { get; set; }

        [DataMember]
        public string SelfHostSecret { get; set; }

        /// <summary>Optional host name others use to reach the hosted relay (a dynamic DNS name); empty = detect the public IP.</summary>
        [DataMember]
        public string SelfHostAddress { get; set; }

        public AppSettings()
        {
            AutoCheckUpdates = true;
            AutoStartInternetShare = true;
            RequireConsentPrompt = false;
            UpdateFeedUrl = AppVersion.DefaultUpdateFeedUrl;
            RelayServerUrl = AppVersion.DefaultRelayUrl;
            RelaySecret = AppVersion.DefaultRelaySecret;
        }
    }

    public class AppSettingsStore
    {
        private readonly string _filePath;

        public AppSettingsStore()
            : this(GetDefaultFilePath())
        {
        }

        public AppSettingsStore(string filePath)
        {
            _filePath = filePath;
        }

        public static string GetDefaultFilePath()
        {
            string appData = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
            return Path.Combine(appData, "OneLinkRDP", "settings.json");
        }

        public AppSettings Load()
        {
            try
            {
                if (!File.Exists(_filePath))
                    return new AppSettings();

                byte[] bytes = File.ReadAllBytes(_filePath);
                if (bytes.Length == 0)
                    return new AppSettings();

                var serializer = new DataContractJsonSerializer(typeof(AppSettings));
                using (var ms = new MemoryStream(bytes))
                {
                    return (serializer.ReadObject(ms) as AppSettings) ?? new AppSettings();
                }
            }
            catch
            {
                return new AppSettings();
            }
        }

        public void Save(AppSettings settings)
        {
            try
            {
                string dir = Path.GetDirectoryName(_filePath);
                if (!string.IsNullOrEmpty(dir) && !Directory.Exists(dir))
                    Directory.CreateDirectory(dir);

                var serializer = new DataContractJsonSerializer(typeof(AppSettings));
                byte[] jsonBytes;
                using (var ms = new MemoryStream())
                {
                    serializer.WriteObject(ms, settings ?? new AppSettings());
                    jsonBytes = ms.ToArray();
                }

                string tmpPath = _filePath + ".tmp";
                File.WriteAllBytes(tmpPath, jsonBytes);
                if (File.Exists(_filePath))
                    File.Replace(tmpPath, _filePath, null);
                else
                    File.Move(tmpPath, _filePath);
            }
            catch { }
        }
    }

    public class ProfileStore
    {
        private readonly string _filePath;

        public ProfileStore()
            : this(GetDefaultFilePath())
        {
        }

        public ProfileStore(string filePath)
        {
            _filePath = filePath;
        }

        public string FilePath
        {
            get { return _filePath; }
        }

        public static string GetDefaultFilePath()
        {
            string appData = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
            return Path.Combine(appData, "OneLinkRDP", "profiles.json");
        }

        public List<ConnectionProfile> Load()
        {
            try
            {
                if (!File.Exists(_filePath))
                {
                    return new List<ConnectionProfile>
                    {
                        new ConnectionProfile
                        {
                            Name = "Work PC (Admin)",
                            Host = "",
                            Port = 3389,
                            AdminSession = true,
                            RequireNla = true,
                            CertVerification = CertVerificationMode.Strict
                        }
                    };
                }

                byte[] bytes = File.ReadAllBytes(_filePath);
                if (bytes.Length == 0)
                    return new List<ConnectionProfile>();

                var serializer = new DataContractJsonSerializer(typeof(List<ConnectionProfile>));
                using (var ms = new MemoryStream(bytes))
                {
                    var list = serializer.ReadObject(ms) as List<ConnectionProfile>;
                    return list ?? new List<ConnectionProfile>();
                }
            }
            catch
            {
                return new List<ConnectionProfile>();
            }
        }

        public void Save(List<ConnectionProfile> profiles)
        {
            string dir = Path.GetDirectoryName(_filePath);
            if (!string.IsNullOrEmpty(dir) && !Directory.Exists(dir))
                Directory.CreateDirectory(dir);

            var serializer = new DataContractJsonSerializer(typeof(List<ConnectionProfile>));
            byte[] jsonBytes;
            using (var ms = new MemoryStream())
            {
                serializer.WriteObject(ms, profiles ?? new List<ConnectionProfile>());
                jsonBytes = ms.ToArray();
            }

            string tmpPath = _filePath + ".tmp";
            File.WriteAllBytes(tmpPath, jsonBytes);
            if (File.Exists(_filePath))
            {
                File.Replace(tmpPath, _filePath, null);
            }
            else
            {
                File.Move(tmpPath, _filePath);
            }
        }
    }
}
