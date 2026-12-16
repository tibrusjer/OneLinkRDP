using System.Reflection;

[assembly: AssemblyTitle("OneLink RDP")]
[assembly: AssemblyProduct("OneLink RDP")]
[assembly: AssemblyDescription("1-Step Share Link & Secure Admin RDP Launcher (LAN + Internet)")]
[assembly: AssemblyVersion("1.0.2.0")]
[assembly: AssemblyFileVersion("1.0.2.0")]

namespace SecureRdpManager
{
    public static class AppVersion
    {
        public const string ProductName = "OneLink RDP";
        public const string Current = "1.0.2";

        /// <summary>
        /// Built-in GitHub Releases API feed for automatic update checks.
        /// Users can override this in the app's Updates &amp; Setup Guide tab.
        /// </summary>
        public const string DefaultUpdateFeedUrl = "https://api.github.com/repos/tibrusjer/OneLinkRDP/releases/latest";

        /// <summary>
        /// Built-in WSS relay server URL so the app automatically generates links
        /// that work on both LAN and the internet on startup.
        /// </summary>
        public const string DefaultRelayUrl = "wss://relay.limadd.com";

        /// <summary>
        /// Optional shared secret matching RELAY_SECRET on your self-hosted relay server.
        /// </summary>
        public const string DefaultRelaySecret = "";
    }
}
