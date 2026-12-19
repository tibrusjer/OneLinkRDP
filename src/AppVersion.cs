using System.Reflection;

[assembly: AssemblyTitle("OneLink RDP")]
[assembly: AssemblyProduct("OneLink RDP")]
[assembly: AssemblyDescription("Easy remote control over the internet with a Partner ID and PIN")]
[assembly: AssemblyVersion("0.0.8.0")]
[assembly: AssemblyFileVersion("0.0.8.0")]

namespace SecureRdpManager
{
    public static class AppVersion
    {
        public const string ProductName = "OneLink RDP";
        public const string Current = "0.0.8";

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
        /// Automatic fallback relay URL pointing to the same Render deployment if a local
        /// DNS resolver hasn't picked up the custom domain yet.
        /// </summary>
        public const string FallbackRelayUrl = "wss://onelink-rdp-relay.onrender.com";

        /// <summary>
        /// Optional shared secret matching RELAY_SECRET on your self-hosted relay server.
        /// </summary>
        public const string DefaultRelaySecret = "";

        /// <summary>How to run your own relay server (opened from Settings).</summary>
        public const string SelfHostingGuideUrl = "https://github.com/tibrusjer/OneLinkRDP/blob/main/docs/self-hosting.md";
    }
}
