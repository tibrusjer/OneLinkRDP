using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Net.WebSockets;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using SecureRdpManager;

public static class TestRunner
{
    private static int _passed = 0;
    private static int _failed = 0;

    private static void Assert(bool condition, string name)
    {
        if (condition)
        {
            _passed++;
            Console.WriteLine("  [PASS] " + name);
        }
        else
        {
            _failed++;
            Console.WriteLine("  [FAIL] " + name);
        }
    }

    public static int Main(string[] args)
    {
        Console.WriteLine("=== Secure RDP Manager Automated Tests ===");

        // 1. Input injection & validation tests
        Assert(SecurityGuard.ValidateHost("work-pc.corp.local", "Host") == null, "Valid FQDN accepted");
        Assert(SecurityGuard.ValidateHost("100.88.12.34", "Host") == null, "Valid Tailscale IPv4 accepted");
        Assert(SecurityGuard.ValidateHost("10.0.0.5", "Host") == null, "Valid RFC1918 IPv4 accepted");
        Assert(SecurityGuard.ValidateHost("host\r\nredirectdrives:i:1", "Host") != null, "CRLF RDP injection rejected");
        Assert(SecurityGuard.ValidateHost("host \"/admin\"", "Host") != null, "Quote/space argument injection rejected");
        Assert(SecurityGuard.ValidateHost("work-pc:3389", "Host") != null, "Inline port in host rejected");
        Assert(SecurityGuard.ValidatePort(3389) == null, "Standard RDP port accepted");
        Assert(SecurityGuard.ValidatePort(0) != null && SecurityGuard.ValidatePort(70000) != null, "Out-of-range ports rejected");
        Assert(SecurityGuard.ValidateUsername("CORP\\alice.admin") == null, "DOMAIN\\user format accepted");
        Assert(SecurityGuard.ValidateUsername("GENERALSEKRET\u00C6R\\post") == null, "Unicode Norwegian username (ÆØÅ) accepted");
        Assert(SecurityGuard.ValidateUsername("user\nmalicious") != null, "Newline in username rejected");

        // 2. Network / Risk classification tests
        Assert(SecurityGuard.IsTailscaleCgnat(IPAddress.Parse("100.64.0.1")), "100.64.0.1 classified as Tailscale CGNAT");
        Assert(SecurityGuard.IsTailscaleCgnat(IPAddress.Parse("100.127.255.254")), "100.127.255.254 classified as Tailscale CGNAT");
        Assert(!SecurityGuard.IsTailscaleCgnat(IPAddress.Parse("100.128.0.1")), "100.128.0.1 NOT classified as Tailscale CGNAT");

        Assert(SecurityGuard.AssessTarget("100.90.1.5", false, "").Level == AddressRiskLevel.TailscaleCgnat,
            "Tailscale IP assessed as TailscaleCgnat");
        Assert(SecurityGuard.AssessTarget("192.168.1.50", false, "").Level == AddressRiskLevel.PrivateOrVpn,
            "192.168.x.x assessed as PrivateOrVpn");
        Assert(SecurityGuard.AssessTarget("10.20.30.40", false, "").Level == AddressRiskLevel.PrivateOrVpn,
            "10.x.x.x assessed as PrivateOrVpn");
        Assert(SecurityGuard.AssessTarget("203.0.113.10", false, "").Level == AddressRiskLevel.PublicIpDirect,
            "Public IP without RD Gateway flagged as PublicIpDirect warning");
        Assert(SecurityGuard.AssessTarget("203.0.113.10", true, "rdg.company.com").Level == AddressRiskLevel.PublicIpWithGateway,
            "Public IP with RD Gateway assessed as PublicIpWithGateway");

        // 3. Hardened RDP content generation tests
        var hardenedProfile = new ConnectionProfile
        {
            Name = "Corp Work PC",
            Host = "100.101.102.103",
            Port = 3389,
            Username = "CORP\\adminuser",
            AdminSession = true,
            RequireNla = true,
            CertVerification = CertVerificationMode.Strict,
            AllowClipboard = false,
            AllowLocalDrives = false,
            UseRdGateway = false
        };

        string rdp = RdpConfigBuilder.BuildRdpContent(hardenedProfile, false);
        Assert(rdp.Contains("full address:s:100.101.102.103\r\n"), "RDP full address formatted cleanly");
        Assert(rdp.Contains("administrative session:i:1\r\n"), "Admin session flag set");
        Assert(rdp.Contains("enablecredsspsupport:i:1\r\n"), "NLA enforced");
        Assert(rdp.Contains("authentication level:i:2\r\n"), "Strict cert verification (level 2) enforced");
        Assert(rdp.Contains("prompt for credentials:i:0\r\n"), "Reuses Windows Remember-Me / Credential Manager by default");
        Assert(rdp.Contains("redirectclipboard:i:0\r\n"), "Clipboard disabled by default");
        Assert(rdp.Contains("drivestoredirect:s:\r\n"), "Local drive redirection disabled by default");
        Assert(!rdp.Contains("password"), "No password field emitted into .rdp file");

        // 4. RD Gateway + custom port + forced credential prompt test
        hardenedProfile.Port = 3390;
        hardenedProfile.UseRdGateway = true;
        hardenedProfile.GatewayHost = "rdg.company.com";
        string rdpGw = RdpConfigBuilder.BuildRdpContent(hardenedProfile, true);
        Assert(rdpGw.Contains("full address:s:100.101.102.103:3390\r\n"), "Custom RDP port appended");
        Assert(rdpGw.Contains("gatewayhostname:s:rdg.company.com\r\n"), "RD Gateway host written");
        Assert(rdpGw.Contains("gatewayusagemethod:i:1\r\n"), "RD Gateway always-use enabled");
        Assert(rdpGw.Contains("prompt for credentials:i:1\r\n"), "Forces credential prompt when explicitly requested");

        // 5. Credential target format test
        Assert(CredentialVault.BuildTargetName("100.101.102.103") == "TERMSRV/100.101.102.103",
            "CredentialVault uses native TERMSRV/<host> target format");

        // 6. ProfileStore persistence + secret-free guarantee
        string tmpJson = Path.Combine(Path.GetTempPath(), "srdp_test_" + Guid.NewGuid().ToString("N") + ".json");
        try
        {
            var store = new ProfileStore(tmpJson);
            store.Save(new List<ConnectionProfile> { hardenedProfile });
            string rawJson = File.ReadAllText(tmpJson);
            Assert(!rawJson.ToLowerInvariant().Contains("password"), "Serialized profiles.json contains no password fields");

            var loaded = store.Load();
            Assert(loaded.Count == 1 && loaded[0].Host == "100.101.102.103" && loaded[0].AdminSession && loaded[0].GatewayHost == "rdg.company.com",
                "ProfileStore round-trip save/load preserves fields accurately");
        }
        finally
        {
            try { if (File.Exists(tmpJson)) File.Delete(tmpJson); } catch { }
        }

        // 8. PeerDiscoveryService beacon & anti-spoofing tests
        byte[] beaconBytes = PeerDiscoveryService.SerializeBeacon("Alice-WorkPC", 3389, "CORP\\alice", true, true);
        var lanPeer = PeerDiscoveryService.ParseBeacon(beaconBytes, IPAddress.Parse("192.168.10.22"));
        Assert(lanPeer != null && lanPeer.DisplayName == "Alice-WorkPC" && lanPeer.Host == "192.168.10.22" && lanPeer.UsernameHint == "CORP\\alice",
            "LAN discovery beacon parsed with OS sender IP");

        var tsPeerBeacon = PeerDiscoveryService.ParseBeacon(beaconBytes, IPAddress.Parse("100.77.2.9"));
        Assert(tsPeerBeacon != null && tsPeerBeacon.Host == "100.77.2.9",
            "Tailscale CGNAT discovery beacon accepted");

        var publicPeer = PeerDiscoveryService.ParseBeacon(beaconBytes, IPAddress.Parse("203.0.113.55"));
        Assert(publicPeer == null, "Discovery beacon from public IP strictly rejected");

        Assert(PeerDiscoveryService.ValidateFriendlyName("Bad\r\nName") != null, "Control chars rejected in friendly name");
        Assert(PeerDiscoveryService.ParseBeacon(new byte[2048], IPAddress.Parse("192.168.1.5")) == null, "Oversized beacon rejected");

        // 9. Tailscale status JSON parsing test
        string sampleTsJson = @"{
            ""BackendState"": ""Running"",
            ""Self"": { ""HostName"": ""home-laptop"", ""TailscaleIPs"": [""100.64.0.10""] },
            ""Peer"": {
                ""nodekey:1"": { ""HostName"": ""job-pc"", ""TailscaleIPs"": [""100.88.12.34""], ""Online"": true },
                ""nodekey:2"": { ""HostName"": ""spare-box"", ""TailscaleIPs"": [""100.88.12.99""], ""Online"": false }
            }
        }";
        var tsSummary = new TailscaleStatusSummary { Installed = true };
        HostDiscoveryHelper.ParseTailscaleStatusJson(sampleTsJson, tsSummary);
        Assert(tsSummary.Connected && tsSummary.SelfName == "home-laptop" && tsSummary.SelfIp == "100.64.0.10",
            "Tailscale self name and IP parsed");
        Assert(tsSummary.Peers.Count == 2 && tsSummary.Peers[0].DisplayName == "job-pc" && tsSummary.Peers[0].Online && !tsSummary.Peers[1].Online,
            "Tailscale peer names, IPs, and online statuses parsed");

        // 10. Regression tests for code-review improvements
        string largePad = new string('x', 4000);
        string largeReorderedTsJson = @"{
            ""BackendState"": ""Running"",
            ""Self"": { ""HostName"": ""home-pc"", ""TailscaleIPs"": [""fd7a:115c:a1e0::1"", ""100.64.0.10""] },
            ""Peer"": {
                ""nodekey:big"": { ""Online"": true, ""Padding"": """ + largePad + @""", ""TailscaleIPs"": [""fd7a:115c:a1e0::2"", ""100.99.88.77""], ""HostName"": ""big-work-pc"" }
            }
        }";
        var bigTs = new TailscaleStatusSummary { Installed = true };
        HostDiscoveryHelper.ParseTailscaleStatusJson(largeReorderedTsJson, bigTs);
        Assert(bigTs.Peers.Count == 1 && bigTs.Peers[0].DisplayName == "big-work-pc" && bigTs.Peers[0].Host == "100.99.88.77" && bigTs.Peers[0].Online,
            "Tailscale JSON parser handles >4KB peer blocks, reordered fields, and IPv6-first IP arrays");

        var bcast24 = PeerDiscoveryService.ComputeDirectedBroadcast(IPAddress.Parse("192.168.10.25"), IPAddress.Parse("255.255.255.0"));
        var bcast16 = PeerDiscoveryService.ComputeDirectedBroadcast(IPAddress.Parse("10.5.42.9"), IPAddress.Parse("255.255.0.0"));
        Assert(bcast24 != null && bcast24.ToString() == "192.168.10.255", "Directed /24 broadcast computed accurately");
        Assert(bcast16 != null && bcast16.ToString() == "10.5.255.255", "Directed /16 broadcast computed accurately");

        var ipv6Prof = new ConnectionProfile { Name = "IPv6 PC", Host = "fd00::10", Port = 3390 };
        string ipv6Rdp = RdpConfigBuilder.BuildRdpContent(ipv6Prof, false);
        Assert(ipv6Rdp.Contains("full address:s:[fd00::10]:3390\r\n"), "IPv6 custom port properly bracketed in .rdp file");

        string tmpSettings = Path.Combine(Path.GetTempPath(), "srdp_settings_" + Guid.NewGuid().ToString("N") + ".json");
        try
        {
            var ss = new AppSettingsStore(tmpSettings);
            ss.Save(new AppSettings { RememberedShareName = "MyJobPC" });
            var loadedSettings = ss.Load();
            Assert(loadedSettings.RememberedShareName == "MyJobPC", "AppSettingsStore persists RememberedShareName");
        }
        finally
        {
            try { if (File.Exists(tmpSettings)) File.Delete(tmpSettings); } catch { }
        }

        // 11. UpdateChecker security, semver, manifest, GitHub Releases, and SHA-256 tests
        Assert(UpdateChecker.IsValidHttpsUrl("https://example.com/latest.json"), "HTTPS update URL accepted");
        Assert(!UpdateChecker.IsValidHttpsUrl("http://example.com/latest.json"), "Plaintext HTTP update URL rejected");
        Assert(!UpdateChecker.IsValidHttpsUrl("file:///C:/evil.exe"), "file:// update URL rejected");

        Assert(UpdateChecker.IsNewerVersion("1.1.0", "1.0.0"), "1.1.0 detected as newer than 1.0.0");
        Assert(UpdateChecker.IsNewerVersion("v0.0.3", "0.0.2"), "v0.0.3 detected as newer than 0.0.2");
        Assert(UpdateChecker.IsNewerVersion("0.0.2", "0.0.1"), "0.0.2 detected as newer than 0.0.1");
        Assert(!UpdateChecker.IsNewerVersion("0.0.3", "0.0.3"), "Same 0.0.x version not flagged as newer");
        Assert(UpdateChecker.IsNewerVersion("v2.0", "1.9.9"), "v2.0 detected as newer than 1.9.9");
        Assert(!UpdateChecker.IsNewerVersion("1.0.0", "1.0.0"), "Same version not flagged as newer");
        Assert(!UpdateChecker.IsNewerVersion("0.9.5", "1.0.0"), "Older version not flagged as newer");

        string validSha = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
        string customManifest = @"{
            ""version"": ""1.2.0"",
            ""downloadUrl"": ""https://releases.example.com/SecureRdpManager.exe"",
            ""releaseUrl"": ""https://releases.example.com/v1.2.0"",
            ""sha256"": """ + validSha + @""",
            ""notes"": ""Faster discovery""
        }";
        var updCustom = UpdateChecker.ParseManifestJson(customManifest, "1.0.0");
        Assert(updCustom.Success && updCustom.UpdateAvailable && updCustom.LatestVersion == "1.2.0" && updCustom.ExpectedSha256 == validSha && updCustom.ReleaseNotes == "Faster discovery",
            "Custom latest.json manifest parsed with SHA-256 and update flag");

        string ghManifest = @"{
            ""tag_name"": ""v1.3.0"",
            ""html_url"": ""https://github.com/org/repo/releases/tag/v1.3.0"",
            ""body"": ""GitHub release notes"",
            ""assets"": [
                { ""name"": ""README.txt"", ""browser_download_url"": ""https://github.com/org/repo/releases/download/v1.3.0/README.txt"" },
                { ""name"": ""SecureRdpManager.exe"", ""browser_download_url"": ""https://github.com/org/repo/releases/download/v1.3.0/SecureRdpManager.exe"", ""digest"": ""sha256:" + validSha + @""" }
            ]
        }";
        var updGh = UpdateChecker.ParseManifestJson(ghManifest, "1.0.0");
        Assert(updGh.Success && updGh.UpdateAvailable && updGh.LatestVersion == "1.3.0" && updGh.DownloadUrl.EndsWith("SecureRdpManager.exe") && updGh.ExpectedSha256 == validSha,
            "GitHub Releases API JSON parsed with .exe asset and sha256 digest");

        string ghBodyShaManifest = @"{
            ""tag_name"": ""v1.4.0"",
            ""html_url"": ""https://github.com/tibrusjer/OneLinkRDP/releases/tag/v1.4.0"",
            ""body"": ""## OneLink RDP v1.4.0\n\nSHA256: " + validSha + @""",
            ""assets"": [
                { ""name"": ""OneLinkRDP.exe"", ""browser_download_url"": ""https://github.com/tibrusjer/OneLinkRDP/releases/download/v1.4.0/OneLinkRDP.exe"" }
            ]
        }";
        var updGhBody = UpdateChecker.ParseManifestJson(ghBodyShaManifest, "1.0.0");
        Assert(updGhBody.Success && updGhBody.UpdateAvailable && updGhBody.LatestVersion == "1.4.0" &&
               updGhBody.DownloadUrl.EndsWith("OneLinkRDP.exe") && updGhBody.ExpectedSha256 == validSha,
            "GitHub Releases parser extracts OneLinkRDP.exe asset and SHA256 from release notes");
        // Releases carry both the app and its installer; the updater must always swap in the app.
        string otherSha = "0000000000000000000000000000000000000000000000000000000000000001";
        string ghWithInstaller = @"{
            ""tag_name"": ""v1.5.0"",
            ""body"": ""SHA256: " + validSha + @"\nInstaller SHA256 (OneLinkSetup-1.5.0.exe): " + otherSha + @""",
            ""assets"": [
                { ""name"": ""OneLinkSetup-1.5.0.exe"", ""browser_download_url"": ""https://github.com/tibrusjer/OneLinkRDP/releases/download/v1.5.0/OneLinkSetup-1.5.0.exe"", ""digest"": ""sha256:" + otherSha + @""" },
                { ""name"": ""OneLinkRDP.exe"", ""browser_download_url"": ""https://github.com/tibrusjer/OneLinkRDP/releases/download/v1.5.0/OneLinkRDP.exe"", ""digest"": ""sha256:" + validSha + @""" },
                { ""name"": ""OneLinkRDP.exe.sha256.txt"", ""browser_download_url"": ""https://github.com/tibrusjer/OneLinkRDP/releases/download/v1.5.0/OneLinkRDP.exe.sha256.txt"" }
            ]
        }";
        var updInst = UpdateChecker.ParseManifestJson(ghWithInstaller, "1.0.0");
        Assert(updInst.Success && updInst.DownloadUrl != null && updInst.DownloadUrl.EndsWith("/OneLinkRDP.exe") && updInst.ExpectedSha256 == validSha,
            "Updater picks OneLinkRDP.exe and its digest even when the installer is listed first");
        string ghInstallerOnly = ghWithInstaller.Replace(@"{ ""name"": ""OneLinkRDP.exe"", ""browser_download_url"": ""https://github.com/tibrusjer/OneLinkRDP/releases/download/v1.5.0/OneLinkRDP.exe"", ""digest"": ""sha256:" + validSha + @""" },", "");
        var updInstOnly = UpdateChecker.ParseManifestJson(ghInstallerOnly, "1.0.0");
        Assert(updInstOnly.Success && updInstOnly.DownloadUrl == null,
            "Updater never offers the installer as a replacement for the app exe");
        Assert(UpdateChecker.IsInstallerAssetName("OneLinkSetup-0.0.9.exe") && !UpdateChecker.IsInstallerAssetName("OneLinkRDP.exe"),
            "Installer asset names recognised");
        Assert(string.CompareOrdinal(UpdateChecker.AppExeAssetName, "OneLinkSetup-0.0.9.exe") < 0,
            "Installer asset sorts after OneLinkRDP.exe, so updaters up to 0.0.8 still pick the app");

        // Installed vs portable detection
        string lad = @"C:\Users\kari\AppData\Local";
        Assert(InstallInfo.IsInstalledPath(@"C:\Users\kari\AppData\Local\Programs\OneLink\OneLinkRDP.exe", lad) ||
               Path.DirectorySeparatorChar != '\\',
            "Exe in %LocalAppData%\\Programs\\OneLink detected as installed");
        Assert(!InstallInfo.IsInstalledPath(@"C:\Users\kari\Downloads\OneLinkRDP.exe", lad), "Exe in Downloads detected as portable");
        Assert(!InstallInfo.IsInstalledPath(null, lad), "Missing exe path is not treated as installed");

        Assert(AppVersion.DefaultUpdateFeedUrl == "https://api.github.com/repos/tibrusjer/OneLinkRDP/releases/latest",
            "Built-in DefaultUpdateFeedUrl points to tibrusjer/OneLinkRDP GitHub Releases API");
        Assert(AppVersion.DefaultRelayUrl == "wss://relay.limadd.com",
            "Built-in DefaultRelayUrl points to wss://relay.limadd.com");
        Assert(new AppSettings().AutoStartInternetShare == true,
            "AutoStartInternetShare defaults to true for automatic internet links");
        Assert(!new AppSettings().AsksConsent, "A viewer with the ID and PIN gets in without approval by default");
        Assert(!new AppSettings { RequireConsentPrompt = true }.AsksConsent, "The old ticked-by-default consent setting no longer asks");
        Assert(new AppSettings { RequireConsentPrompt = true, ConsentPromptSetByUser = true }.AsksConsent, "Consent prompt when the user turned it on");
        Assert(VirtualDisplay.HashMatches(Encoding.ASCII.GetBytes("abc"), "BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD"),
            "Virtual screen download check accepts the right SHA-256");
        Assert(!VirtualDisplay.HashMatches(Encoding.ASCII.GetBytes("abd"), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"),
            "Virtual screen download check refuses a changed file");
        Assert(VirtualDisplay.NefconSha256.Length == 64 && VirtualDisplay.DriverSha256.Length == 64 &&
               VirtualDisplay.NefconUrl.StartsWith("https://github.com/") && VirtualDisplay.DriverUrl.StartsWith("https://github.com/"),
            "Virtual screen downloads are pinned GitHub release files");

        string httpDowngradeManifest = @"{ ""version"": ""2.0.0"", ""downloadUrl"": ""http://evil.example.com/app.exe"", ""releaseUrl"": ""https://example.com/v2"" }";
        var updHttp = UpdateChecker.ParseManifestJson(httpDowngradeManifest, "1.0.0");
        Assert(updHttp.Success && updHttp.DownloadUrl == null && updHttp.ReleaseUrl == "https://example.com/v2",
            "Non-HTTPS downloadUrl stripped by security check");

        string badShaManifest = @"{ ""version"": ""2.0.0"", ""downloadUrl"": ""https://example.com/app.exe"", ""sha256"": ""not-a-valid-hash"" }";
        Assert(!UpdateChecker.ParseManifestJson(badShaManifest, "1.0.0").Success, "Invalid SHA-256 hash format rejected");

        string tmpShaFile = Path.Combine(Path.GetTempPath(), "srdp_sha_" + Guid.NewGuid().ToString("N") + ".txt");
        try
        {
            File.WriteAllBytes(tmpShaFile, System.Text.Encoding.ASCII.GetBytes("abc"));
            Assert(UpdateChecker.ComputeFileSha256(tmpShaFile) == validSha, "SHA-256 file hash matches standard test vector");
        }
        finally
        {
            try { if (File.Exists(tmpShaFile)) File.Delete(tmpShaFile); } catch { }
        }

        // 12. Relay URL validation and room token generation tests
        string rErr;
        Assert(RelayHelper.NormalizeAndValidateRelayUrl("https://my-relay.fly.dev", out rErr) == "wss://my-relay.fly.dev/ws" && rErr == null,
            "https:// relay URL normalized to wss://.../ws");
        Assert(RelayHelper.NormalizeAndValidateRelayUrl("ws://evil.example.com", out rErr) == null && rErr != null,
            "Plaintext ws:// rejected for non-loopback relay hosts");
        Assert(RelayHelper.NormalizeAndValidateRelayUrl("ws://127.0.0.1:8080", out rErr) == "ws://127.0.0.1:8080/ws",
            "Loopback ws://127.0.0.1 allowed for local dev/testing");

        // Self-hosted relays: setup codes and no fallback to OneLink's relay
        string scUrl, scSecret, scErr;
        string setupCode = RelayHelper.BuildSetupCode("wss://relay.example.org/ws", "s3cret-\u00E6\u00F8\u00E5");
        Assert(setupCode.StartsWith("onelink-relay:") && setupCode.IndexOf('+') < 0 && setupCode.IndexOf('/') < 0 && setupCode.IndexOf('=') < 0,
            "Relay setup code is URL-safe text");
        Assert(RelayHelper.TryParseSetupCode("  " + setupCode + "\r\n", out scUrl, out scSecret, out scErr) &&
            scUrl == "wss://relay.example.org/ws" && scSecret == "s3cret-\u00E6\u00F8\u00E5" && scErr == null,
            "Relay setup code round-trips URL and Unicode secret");
        Assert(RelayHelper.TryParseSetupCode(RelayHelper.BuildSetupCode("https://relay.example.org", ""), out scUrl, out scSecret, out scErr) &&
            scUrl == "wss://relay.example.org/ws" && scSecret == "", "Relay setup code without secret, https:// normalized");
        Assert(!RelayHelper.TryParseSetupCode(RelayHelper.BuildSetupCode("ws://evil.example.com", "x"), out scUrl, out scSecret, out scErr) &&
            scUrl == null && scErr != null, "Relay setup code with plaintext remote ws:// rejected");
        Assert(!RelayHelper.TryParseSetupCode("onelink-relay:%%%", out scUrl, out scSecret, out scErr) && scErr != null,
            "Broken relay setup code rejected");
        Assert(!RelayHelper.TryParseSetupCode("wss://relay.example.org", out scUrl, out scSecret, out scErr) && scErr != null,
            "Plain URL is not a setup code");
        Assert(RelayHelper.IsBuiltInRelay(AppVersion.DefaultRelayUrl) && RelayHelper.IsBuiltInRelay("https://relay.limadd.com/") &&
            RelayHelper.IsBuiltInRelay(AppVersion.FallbackRelayUrl), "OneLink's own relay addresses recognized");
        Assert(!RelayHelper.IsBuiltInRelay("wss://relay.example.org") && RelayHelper.FallbackFor("wss://relay.example.org") == null,
            "Self-hosted relay never falls back to OneLink's relay");
        Assert(RelayHelper.FallbackFor(AppVersion.DefaultRelayUrl) == AppVersion.FallbackRelayUrl,
            "OneLink's relay keeps its fallback address");

        string genToken = RelayHelper.GenerateRoomToken();
        Assert(RelayHelper.IsValidRoomToken(genToken) && genToken.Length >= 40, "Generated 256-bit room token valid");

        Assert(PeerDiscoveryService.ValidateFriendlyName("Generalsekret\u00E6r PC") == null,
            "Unicode Norwegian friendly PC name accepted");

        // 13. Live end-to-end relay test: host + viewer over the Node.js WebSocket relay with the Partner ID + PIN cipher
        if (args != null && args.Length >= 2)
        {
            string liveRelayUrl = args[0];
            string liveSecret = args[1];
            bool e2eOk = RunLiveRelayE2ETest(liveRelayUrl, liveSecret).GetAwaiter().GetResult();
            Assert(e2eOk, "Live E2E encrypted packets round-trip host <-> viewer through Node.js WebSocket relay");

            bool badSecretRejected = RunBadSecretTest(liveRelayUrl, "wrong-secret").GetAwaiter().GetResult();
            Assert(badSecretRejected, "Relay server rejected unauthorized X-Relay-Secret");

            bool peerLeft = RunHostLeftTest(liveRelayUrl, liveSecret).GetAwaiter().GetResult();
            Assert(peerLeft, "Viewer is told peer_left when the host disconnects");

            RunLiveRemoteControlTests(liveRelayUrl, liveSecret);
            RunLiveUnattendedTests(liveRelayUrl, liveSecret);
        }

        // 13b. The relay built into the app ("Host a Relay on This PC"): TLS with a pinned self-signed certificate
        RunEmbeddedRelayTests();

        // 14. TeamViewer-style Partner ID, PIN, SPAKE2 + E2E session cipher, and PacketCodec tests
        string pid = RemoteProtocol.GeneratePartnerId();
        string pin = RemoteProtocol.GenerateSessionPin();
        Assert(RemoteProtocol.IsValidPartnerId(pid) && pid.Length == 11, "Generated 9-digit formatted Partner ID valid");
        Assert(RemoteProtocol.IsValidPin(pin) && pin.Length == 6, "Generated 6-digit Session PIN valid");
        string derivedRoom = RemoteProtocol.DeriveRelayRoomToken(pid);
        Assert(RelayHelper.IsValidRoomToken(derivedRoom) && !derivedRoom.Contains(RemoteProtocol.NormalizeDigits(pid)),
            "Derived relay room token is valid 43-char hash and hides raw Partner ID");

        string parsedId, parsedPin;
        Assert(RemoteProtocol.TryParseSharedInviteText("ID: 482 915 307 | PIN: 739412", out parsedId, out parsedPin) &&
               parsedId == "482 915 307" && parsedPin == "739412",
            "Parsed 'ID: ... | PIN: ...' clipboard invite text cleanly");

        RunRemoteSecurityTests();
        RunUnattendedTests();
        RunAddressBookTests();
        RunRecordingTests();

        byte[] mBytes = PacketCodec.EncodeMouseEvent(RemoteMouseAction.Wheel, 32768, 16384, -120);
        RemoteMouseAction mAct; ushort mx, my; int mw;
        Assert(PacketCodec.TryDecodeMouseEvent(mBytes, out mAct, out mx, out my, out mw) &&
               mAct == RemoteMouseAction.Wheel && mx == 32768 && my == 16384 && mw == -120,
            "MouseEvent codec round-trips normalized coords and wheel delta");

        byte[] kBytes = PacketCodec.EncodeKeyEvent(true, 0x41);
        bool kUp; ushort kVk;
        Assert(PacketCodec.TryDecodeKeyEvent(kBytes, out kUp, out kVk) && kUp && kVk == 0x41,
            "KeyEvent codec round-trips key-up and VK code");

        // 15. Change-only screen streaming: ScreenUpdate / MonitorList codecs
        var upd = new ScreenUpdate
        {
            MonitorIndex = 1, IsKeyframe = true, CursorVisible = true,
            SourceWidth = 2560, SourceHeight = 1440, CanvasWidth = 1600, CanvasHeight = 900,
            CursorX = 1234, CursorY = 65535
        };
        upd.Regions.Add(new ScreenRegion { X = 0, Y = 0, Width = 64, Height = 64, Jpeg = new byte[] { 0xFF, 0xD8, 1, 2, 3 } });
        upd.Regions.Add(new ScreenRegion { X = 1536, Y = 836, Width = 64, Height = 64, Jpeg = new byte[] { 0xFF, 0xD8, 9, 9 } });
        byte[] updBytes = PacketCodec.EncodeScreenUpdate(upd);
        ScreenUpdate updBack;
        Assert(PacketCodec.TryDecodeScreenUpdate(updBytes, out updBack) && updBack.MonitorIndex == 1 && updBack.IsKeyframe &&
               updBack.CursorVisible && updBack.SourceWidth == 2560 && updBack.CanvasHeight == 900 && updBack.CursorX == 1234 &&
               updBack.CursorY == 65535 && updBack.Regions.Count == 2 && updBack.Regions[1].X == 1536 && updBack.Regions[1].Jpeg.Length == 4,
            "ScreenUpdate codec round-trips header, cursor and regions");

        byte[] truncated = new byte[updBytes.Length - 1];
        Buffer.BlockCopy(updBytes, 0, truncated, 0, truncated.Length);
        Assert(!PacketCodec.TryDecodeScreenUpdate(truncated, out updBack), "ScreenUpdate decoder rejects truncated payload");

        byte[] trailing = new byte[updBytes.Length + 3];
        Buffer.BlockCopy(updBytes, 0, trailing, 0, updBytes.Length);
        Assert(!PacketCodec.TryDecodeScreenUpdate(trailing, out updBack), "ScreenUpdate decoder rejects trailing bytes");

        upd.Regions[1].X = 1580; // 1580 + 64 > 1600 canvas width
        Assert(!PacketCodec.TryDecodeScreenUpdate(PacketCodec.EncodeScreenUpdate(upd), out updBack),
            "ScreenUpdate decoder rejects regions outside the canvas");

        var cursorOnly = new ScreenUpdate { SourceWidth = 800, SourceHeight = 600, CanvasWidth = 800, CanvasHeight = 600, CursorX = 5, CursorY = 6 };
        byte[] cursorOnlyBytes = PacketCodec.EncodeScreenUpdate(cursorOnly);
        Assert(cursorOnlyBytes.Length == 25 && PacketCodec.TryDecodeScreenUpdate(cursorOnlyBytes, out updBack) && updBack.Regions.Count == 0,
            "Pointer-only ScreenUpdate is a 25-byte header");

        var mons = new List<MonitorDescriptor>
        {
            new MonitorDescriptor { Left = 0, Top = 0, Width = 1920, Height = 1080, IsPrimary = true, Name = "DISPLAY1" },
            new MonitorDescriptor { Left = 1920, Top = -200, Width = 2560, Height = 1440, IsPrimary = false, Name = "DISPLAY2" }
        };
        List<MonitorDescriptor> monsBack; int activeBack;
        Assert(PacketCodec.TryDecodeMonitorList(PacketCodec.EncodeMonitorList(mons, 1), out monsBack, out activeBack) &&
               activeBack == 1 && monsBack.Count == 2 && monsBack[1].Top == -200 && monsBack[1].Width == 2560 &&
               monsBack[0].IsPrimary && monsBack[1].Name == "DISPLAY2" && monsBack[1].Index == 1,
            "MonitorList codec round-trips layout, primary flag and names");

        ushort vX, vY;
        NativeInputAndScreen.MapMonitorToVirtualDesktop(0, 0, mons[1], mons, out vX, out vY);
        Assert(Math.Abs(vX - 1920 * 65535.0 / 4479) < 2 && vY == 0,
            "Monitor-relative mouse position maps onto the virtual desktop");

        // 16. Dirty tile tracking
        int fw = 200, fh = 130, fstride = fw * 4;
        byte[] surface = new byte[fstride * fh];
        var surfHandle = System.Runtime.InteropServices.GCHandle.Alloc(surface, System.Runtime.InteropServices.GCHandleType.Pinned);
        try
        {
            IntPtr sp = surfHandle.AddrOfPinnedObject();
            using (var tracker = new DirtyTileTracker(fw, fh, 64))
            {
                tracker.UpdateFromSurface(sp, fstride, 0, 0, fw, fh);
                Assert(tracker.TakeDirtyRects().Count == 0, "Identical frame produces no dirty tiles");

                surface[(70 * fstride) + 130 * 4] = 0xAB; // pixel (130,70) -> tile (2,1)
                tracker.UpdateFromSurface(sp, fstride, 0, 0, fw, fh);
                List<PixelRect> d1 = tracker.TakeDirtyRects();
                Assert(d1.Count == 1 && d1[0].X == 128 && d1[0].Y == 64 && d1[0].Width == 64 && d1[0].Height == 64,
                    "Single changed pixel marks exactly one tile");
                Assert(tracker.Pixels[(70 * fstride) + 130 * 4] == 0xAB, "Changed pixels are copied into the frame buffer");

                tracker.UpdateFromSurface(sp, fstride, 0, 0, fw, fh);
                Assert(tracker.TakeDirtyRects().Count == 0, "Repainting identical pixels costs nothing");

                surface[(10 * fstride) + 199 * 4 + 1] = 1;  // tile (3,0) edge tile, 8px wide
                surface[(129 * fstride) + 199 * 4 + 2] = 1; // tile (3,2) edge tile, 2px tall
                surface[(100 * fstride) + 199 * 4] = 1;     // tile (3,1)
                tracker.UpdateFromSurface(sp, fstride, 0, 0, fw, fh);
                List<PixelRect> d2 = tracker.TakeDirtyRects();
                Assert(d2.Count == 1 && d2[0].X == 192 && d2[0].Y == 0 && d2[0].Width == 8 && d2[0].Height == 130,
                    "Vertically adjacent dirty tiles merge and clip to frame edges");

                surface[5 * fstride + 5 * 4] = 7; surface[5 * fstride + 70 * 4] = 7;
                tracker.UpdateFromSurface(sp, fstride, 0, 0, 100, 100);
                List<PixelRect> d3 = tracker.TakeDirtyRects();
                Assert(d3.Count == 1 && d3[0].X == 0 && d3[0].Width == 128 && d3[0].Height == 64,
                    "Horizontally adjacent dirty tiles merge into one run");

                surface[120 * fstride + 120 * 4] = 9;
                tracker.UpdateFromSurface(sp, fstride, 0, 0, 100, 100); // change lies outside the reported rect
                Assert(tracker.TakeDirtyRects().Count == 0, "Only OS-reported regions are scanned");

                tracker.MarkAllDirty();
                List<PixelRect> all = tracker.TakeDirtyRects();
                long allArea = 0; foreach (PixelRect r in all) allArea += r.Area;
                Assert(allArea == (long)fw * fh && tracker.DirtyTileCount == 0, "MarkAllDirty covers the whole frame once");

                // Encoder: keyframe covers canvas, regions decode to declared sizes
                var enc = new RegionFrameEncoder();
                List<ScreenUpdate> kf = enc.Encode(tracker, null, true, StreamQuality.HD, 0, new CursorState { X = 100, Y = 65, Visible = true });
                long kfArea = 0; bool sizesOk = true;
                foreach (ScreenRegion r in kf[0].Regions)
                {
                    kfArea += (long)r.Width * r.Height;
                    using (var ms = new MemoryStream(r.Jpeg))
                    using (var img = System.Drawing.Image.FromStream(ms))
                        sizesOk &= img.Width == r.Width && img.Height == r.Height;
                }
                Assert(kf.Count == 1 && kf[0].IsKeyframe && kfArea == (long)fw * fh && sizesOk && kf[0].CursorVisible,
                    "Keyframe encodes the whole canvas as valid JPEG bands");

                List<ScreenUpdate> idle = enc.Encode(tracker, new List<PixelRect>(), false, StreamQuality.HD, 0, new CursorState());
                Assert(idle.Count == 1 && idle[0].Regions.Count == 0 && !idle[0].IsKeyframe, "No changes encode to an empty update");

                List<ScreenUpdate> part = enc.Encode(tracker, new List<PixelRect> { new PixelRect(128, 64, 64, 64) }, false, StreamQuality.HD, 0, new CursorState());
                Assert(part.Count == 1 && part[0].Regions.Count == 1 && part[0].Regions[0].X == 128 && part[0].Regions[0].Width == 64,
                    "Partial update sends only the changed rectangle");
            }
        }
        finally
        {
            surfHandle.Free();
        }

        int cw2, ch2;
        RegionFrameEncoder.GetCanvasSize(StreamQuality.Smooth, 2560, 1440, out cw2, out ch2);
        Assert(cw2 == 1280 && ch2 == 720, "Smooth quality scales 2560x1440 to 1280x720 canvas");
        List<PixelRect> mapped = RegionFrameEncoder.MapToCanvas(new List<PixelRect> { new PixelRect(2496, 1408, 64, 32) }, 2560, 1440, 1280, 720);
        Assert(mapped.Count == 1 && mapped[0].Right == 1280 && mapped[0].Bottom == 720 && mapped[0].X == 1247,
            "Scaled regions get a 1px blend margin and clamp to the canvas");

        // 17. Shared clipboard + file transfer over the E2E channel
        RunTransferTests();

        // 18. Admin prompt & lock screen helper: window <-> desktop agent pipe protocol
        RunHostAgentTests();

        // 19. Game streaming: input, capability and video packets, colour conversion, H.264 loopback
        RunGameStreamingTests();

        Console.WriteLine(string.Format("=== Results: {0} passed, {1} failed ===", _passed, _failed));
        return _failed == 0 ? 0 : 1;
    }

    private static void RunHostAgentTests()
    {
        var ms = new MemoryStream();
        var wl = new object();
        var m = AgentProtocol.Msg("start");
        m["pin"] = "739412";
        m["relayUrl"] = "wss://relay.example";
        m["n"] = 42L;
        m["ok"] = true;
        AgentProtocol.Write(ms, wl, m);
        var clip = AgentProtocol.Msg("clipboard");
        clip["text"] = "Hei \u00C6\u00D8\u00C5 \"quoted\"\n";
        AgentProtocol.Write(ms, wl, clip);
        ms.Position = 0;
        var r1 = AgentProtocol.Read(ms);
        var r2 = AgentProtocol.Read(ms);
        var r3 = AgentProtocol.Read(ms);
        Assert(r1 != null && AgentProtocol.Str(r1, "t") == "start" && AgentProtocol.Str(r1, "pin") == "739412" &&
               AgentProtocol.Long(r1, "n") == 42 && AgentProtocol.Bool(r1, "ok") && !AgentProtocol.Bool(r1, "missing"),
            "Agent pipe messages round-trip strings, numbers and flags");
        Assert(r2 != null && AgentProtocol.Str(r2, "text") == "Hei \u00C6\u00D8\u00C5 \"quoted\"\n", "Agent pipe keeps Unicode clipboard text intact");
        Assert(r3 == null, "Agent pipe read returns null at end of stream (window closed)");

        bool rejected = false;
        try { AgentProtocol.Read(new MemoryStream(new byte[] { 0xFF, 0xFF, 0xFF, 0x7F, 1, 2 })); }
        catch (InvalidDataException) { rejected = true; }
        Assert(rejected, "Agent pipe rejects an oversized length prefix");

        rejected = false;
        byte[] junk = Encoding.UTF8.GetBytes("[1,2]");
        var jm = new MemoryStream();
        jm.Write(new byte[] { (byte)junk.Length, 0, 0, 0 }, 0, 4);
        jm.Write(junk, 0, junk.Length);
        jm.Position = 0;
        try { AgentProtocol.Read(jm); }
        catch (InvalidDataException) { rejected = true; }
        Assert(rejected, "Agent pipe rejects messages without a type");

        var p = new FileTransferProgress { Id = 4000000000, Incoming = true, FileName = "a.txt", TotalBytes = 5000000000L, TransferredBytes = 7, Completed = true, SavedPath = "C:\\x\\a.txt" };
        var back = AgentProtocol.ToProgress(AgentProtocol.FromProgress(p));
        Assert(back.Id == p.Id && back.Incoming && back.FileName == "a.txt" && back.TotalBytes == p.TotalBytes &&
               back.TransferredBytes == 7 && back.Completed && !back.Failed && back.SavedPath == p.SavedPath,
            "File transfer progress survives the agent pipe (uint id, >4 GB sizes)");

        Assert(!InputDesktop.Sync(), "Desktop following is off outside the SYSTEM desktop agent");
        Assert(AgentProtocol.PipeName(1) == "OneLinkHostAgent-1", "Agent pipe name is per Windows session");
    }

    private static void RunTransferTests()
    {
        string clip;
        string unicode = "Hei p\u00E5 deg \u00C6\u00D8\u00C5 \U0001F600";
        Assert(TransferCodec.TryDecodeClipboardText(TransferCodec.EncodeClipboardText(unicode), out clip) && clip == unicode,
            "ClipboardText codec round-trips Unicode text");
        Assert(!TransferCodec.TryDecodeClipboardText(new byte[TransferCodec.MaxClipboardBytes + 1], out clip),
            "ClipboardText over 1 MB rejected");
        Assert(!TransferCodec.TryDecodeClipboardText(new byte[] { 0xC3, 0x28 }, out clip),
            "ClipboardText with invalid UTF-8 rejected");

        uint oid; long osize; string oname;
        Assert(TransferCodec.TryDecodeFileOffer(TransferCodec.EncodeFileOffer(0xDEADBEEF, 5000000000L, "r\u00E6port.pdf"), out oid, out osize, out oname) &&
               oid == 0xDEADBEEF && osize == 5000000000L && oname == "r\u00E6port.pdf",
            "FileOffer codec round-trips id, 64-bit size and Unicode name");

        Assert(FileTransferManager.SanitizeFileName("..\\..\\Windows\\System32\\evil.dll") == "evil.dll", "Sanitize strips backslash path traversal");
        Assert(FileTransferManager.SanitizeFileName("../../etc/passwd") == "passwd", "Sanitize strips slash path traversal");
        Assert(FileTransferManager.SanitizeFileName("C:evil.txt") == "C_evil.txt", "Sanitize blocks drive-relative names");
        Assert(FileTransferManager.SanitizeFileName("file.txt:Zone.Identifier") == "file.txt_Zone.Identifier", "Sanitize blocks alternate data streams");
        Assert(FileTransferManager.SanitizeFileName("CON.txt") == "_CON.txt" && FileTransferManager.SanitizeFileName("lpt1") == "_lpt1", "Sanitize prefixes reserved device names");
        Assert(FileTransferManager.SanitizeFileName("..") == "received-file" && FileTransferManager.SanitizeFileName("") == "received-file", "Sanitize replaces empty names");
        Assert(FileTransferManager.SanitizeFileName("notes. . ") == "notes" && FileTransferManager.SanitizeFileName(".hidden") == "hidden", "Sanitize trims dots and spaces");
        Assert(FileTransferManager.SanitizeFileName("a\u0001b?.txt") == "a_b_.txt", "Sanitize replaces control and wildcard characters");

        string root = Path.Combine(Path.GetTempPath(), "onelink-xfer-" + Guid.NewGuid().ToString("N"));
        string srcDir = Path.Combine(root, "src");
        string recvDir = Path.Combine(root, "recv");
        Directory.CreateDirectory(srcDir);
        try
        {
            // Two managers wired back to back through the real E2E cipher, like Viewer <-> Host.
            E2ESessionCipher viewerSide, hostSide;
            if (!RunHandshake("482 915 307", "739412", "482 915 307", "739412", out hostSide, out viewerSide))
                throw new InvalidOperationException("Handshake failed in transfer test setup.");
            FileTransferManager sender = null, receiver = null;
            var pipeLock = new object();
            Func<FileTransferManager> getReceiver = () => receiver;
            Func<FileTransferManager> getSender = () => sender;
            sender = new FileTransferManager(Path.Combine(root, "unused"), (t, p, ct) => Deliver(viewerSide, hostSide, t, p, getReceiver(), pipeLock));
            receiver = new FileTransferManager(recvDir, (t, p, ct) => Deliver(hostSide, viewerSide, t, p, getSender(), pipeLock));
            var results = new List<FileTransferProgress>();
            receiver.Progress += pr => { lock (results) results.Add(pr); };
            int senderScopes = 0, receiverScopes = 0;
            sender.FileAccessScope = () => { Interlocked.Increment(ref senderScopes); return null; };
            receiver.FileAccessScope = () => { Interlocked.Increment(ref receiverScopes); return null; };

            byte[] data = new byte[300 * 1024 + 123];
            new Random(42).NextBytes(data);
            string srcFile = Path.Combine(srcDir, "Budsjett \u00C6\u00D8\u00C5.bin");
            File.WriteAllBytes(srcFile, data);

            sender.SendFileAsync(srcFile, CancellationToken.None).GetAwaiter().GetResult();
            FileTransferProgress done = null;
            lock (results) foreach (var r in results) if (r.Completed) done = r;
            Assert(done != null && done.SavedPath != null && File.Exists(done.SavedPath) &&
                   Path.GetFileName(done.SavedPath) == "Budsjett \u00C6\u00D8\u00C5.bin" &&
                   BytesEqual(File.ReadAllBytes(done.SavedPath), data),
                "300 KB file transferred through E2E cipher byte-for-byte with Unicode name");
            Assert(Directory.GetFiles(recvDir, "*.onelink-part").Length == 0, "No .part files left after a completed transfer");
            Assert(senderScopes >= 2 && receiverScopes >= 2,
                "File opens, creates and renames run inside FileAccessScope (agent impersonates the signed-in user)");

            sender.SendFileAsync(srcFile, CancellationToken.None).GetAwaiter().GetResult();
            Assert(File.Exists(Path.Combine(recvDir, "Budsjett \u00C6\u00D8\u00C5 (1).bin")),
                "Second copy saved as 'name (1).ext' instead of overwriting");

            // Tampered transfer: correct chunks but wrong checksum -> discarded, no file kept.
            int before = Directory.GetFiles(recvDir).Length;
            receiver.HandlePacket(RemotePacketType.FileOffer, TransferCodec.EncodeFileOffer(77, 4, "bad.txt"));
            receiver.HandlePacket(RemotePacketType.FileChunk, TransferCodec.EncodeFileChunk(77, 0, new byte[] { 1, 2, 3, 4 }, 0, 4));
            receiver.HandlePacket(RemotePacketType.FileComplete, TransferCodec.EncodeFileComplete(77, new byte[32]));
            Assert(Directory.GetFiles(recvDir).Length == before && receiver.ActiveIncomingCount == 0,
                "File with wrong SHA-256 is discarded and its .part file deleted");

            // Out-of-order / oversized chunk aborts the transfer.
            receiver.HandlePacket(RemotePacketType.FileOffer, TransferCodec.EncodeFileOffer(78, 4, "short.txt"));
            receiver.HandlePacket(RemotePacketType.FileChunk, TransferCodec.EncodeFileChunk(78, 0, new byte[8], 0, 8));
            Assert(receiver.ActiveIncomingCount == 0 && Directory.GetFiles(recvDir).Length == before,
                "Chunk larger than the offered size aborts the transfer");

            receiver.HandlePacket(RemotePacketType.FileOffer, TransferCodec.EncodeFileOffer(79, TransferCodec.MaxFileSize + 1, "huge.iso"));
            Assert(receiver.ActiveIncomingCount == 0, "Offer above 4 GB rejected");

            // Sender abort deletes the partial file on the receiver.
            receiver.HandlePacket(RemotePacketType.FileOffer, TransferCodec.EncodeFileOffer(80, 10, "partial.txt"));
            receiver.HandlePacket(RemotePacketType.FileChunk, TransferCodec.EncodeFileChunk(80, 0, new byte[5], 0, 5));
            receiver.HandlePacket(RemotePacketType.FileCancel, TransferCodec.EncodeFileCancel(80, TransferCodec.CancelBySender, "stop"));
            Assert(receiver.ActiveIncomingCount == 0 && Directory.GetFiles(recvDir).Length == before,
                "Sender cancel removes the partial file");

            // Session end cleans up in-progress transfers.
            receiver.HandlePacket(RemotePacketType.FileOffer, TransferCodec.EncodeFileOffer(81, 10, "inflight.txt"));
            receiver.CancelAll("Session ended.");
            Assert(receiver.ActiveIncomingCount == 0 && Directory.GetFiles(recvDir).Length == before,
                "CancelAll on session end removes in-progress files");

            // Path traversal in an offered name stays inside the receive folder.
            byte[] one = new byte[] { 42 };
            byte[] oneHash;
            using (var sha = System.Security.Cryptography.SHA256.Create()) oneHash = sha.ComputeHash(one);
            receiver.HandlePacket(RemotePacketType.FileOffer, TransferCodec.EncodeFileOffer(82, 1, "..\\..\\escape.txt"));
            receiver.HandlePacket(RemotePacketType.FileChunk, TransferCodec.EncodeFileChunk(82, 0, one, 0, 1));
            receiver.HandlePacket(RemotePacketType.FileComplete, TransferCodec.EncodeFileComplete(82, oneHash));
            Assert(File.Exists(Path.Combine(recvDir, "escape.txt")) && !File.Exists(Path.Combine(root, "escape.txt")),
                "Path traversal in offered file name is saved inside the receive folder");

            // Packets for unknown transfer ids are ignored without throwing.
            Assert(receiver.HandlePacket(RemotePacketType.FileChunk, TransferCodec.EncodeFileChunk(999, 0, one, 0, 1)) &&
                   !receiver.HandlePacket(RemotePacketType.ClipboardText, new byte[0]),
                "Unknown transfer ids ignored; non-transfer packets passed through");

            // Receiver rejection stops the sender.
            var rejectingSender = new FileTransferManager(Path.Combine(root, "unused"), (t, p, ct) => Task.Delay(Timeout.Infinite, ct));
            FileTransferProgress rejected = null;
            rejectingSender.Progress += pr => { if (pr.Failed) rejected = pr; };
            byte[] big = new byte[2 * 1024 * 1024];
            string bigFile = Path.Combine(srcDir, "big.bin");
            File.WriteAllBytes(bigFile, big);
            var cts = new CancellationTokenSource();
            cts.CancelAfter(50);
            rejectingSender.SendFileAsync(bigFile, cts.Token).GetAwaiter().GetResult();
            Assert(rejected != null && rejectingSender.ActiveOutgoingCount == 0, "Cancelled outgoing transfer reports failure and cleans up");

            Assert(FileTransferManager.Describe(new FileTransferProgress { Incoming = true, FileName = "a.txt", TotalBytes = 2048, TransferredBytes = 1024 }).Contains("50%"),
                "Progress text shows percentage");
            viewerSide.Dispose();
            hostSide.Dispose();
        }
        finally
        {
            try { Directory.Delete(root, true); } catch { }
        }
    }

    private static Task Deliver(E2ESessionCipher from, E2ESessionCipher to, RemotePacketType type, byte[] payload, FileTransferManager target, object pipeLock)
    {
        byte[] wire;
        RemotePacketType t; byte[] p;
        bool ok;
        // Encrypt + decrypt under one lock so sequence numbers stay in order, as the real send lock guarantees.
        lock (pipeLock)
        {
            wire = from.EncryptPacket(type, payload);
            ok = to.TryDecryptPacket(wire, out t, out p);
        }
        if (ok)
        {
            lock (pipeLock) target.HandlePacket(t, p);
        }
        return Task.FromResult(0);
    }

    private static bool BytesEqual(byte[] a, byte[] b)
    {
        if (a.Length != b.Length) return false;
        for (int i = 0; i < a.Length; i++) if (a[i] != b[i]) return false;
        return true;
    }

    private static void RunGameStreamingTests()
    {
        Console.WriteLine("\n--- Game streaming ---");

        // Relative mouse packets
        byte[] rel = PacketCodec.EncodeRelativeMouseEvent(RemoteMouseAction.Move, -37, 40000, 0);
        RemoteMouseAction rawAct; ushort rx, ry; int rw;
        Assert(PacketCodec.TryDecodeMouseEvent(rel, out rawAct, out rx, out ry, out rw), "Relative mouse packet decodes with the existing decoder");
        bool isRel;
        RemoteMouseAction relAct = PacketCodec.SplitMouseAction(rawAct, out isRel);
        Assert(isRel && relAct == RemoteMouseAction.Move && unchecked((short)rx) == -37 && unchecked((short)ry) == short.MaxValue,
            "Relative move keeps the sign and clamps to int16");
        PacketCodec.TryDecodeMouseEvent(PacketCodec.EncodeMouseEvent(RemoteMouseAction.LeftDown, 10, 20, 0), out rawAct, out rx, out ry, out rw);
        relAct = PacketCodec.SplitMouseAction(rawAct, out isRel);
        Assert(!isRel && relAct == RemoteMouseAction.LeftDown && rx == 10, "Absolute mouse packets are unchanged");

        // Host capabilities
        uint caps;
        Assert(PacketCodec.TryDecodeHostCapabilities(PacketCodec.EncodeHostCapabilities(HostCapability.RelativeMouse | HostCapability.VideoActive), out caps)
            && caps == (HostCapability.RelativeMouse | HostCapability.VideoActive), "Host capability flags round-trip");

        // Video frame packets
        var vh = new VideoFrameHeader { MonitorIndex = 1, IsKeyframe = true, CursorVisible = true, CursorX = 1234, CursorY = 65535,
            SourceWidth = 2560, SourceHeight = 1440, VideoWidth = 1920, VideoHeight = 1080 };
        byte[] fakeH264 = new byte[] { 0, 0, 0, 1, 0x67, 1, 2, 0, 0, 1, 0x65, 9, 9 };
        byte[] vpkt = PacketCodec.EncodeVideoFrame(vh, fakeH264, 0, fakeH264.Length);
        VideoFrameHeader vh2; int voff, vlen;
        Assert(PacketCodec.TryDecodeVideoFrame(vpkt, out vh2, out voff, out vlen) && vh2.IsKeyframe && vh2.CursorVisible && vh2.CursorX == 1234
            && vh2.CursorY == 65535 && vh2.SourceWidth == 2560 && vh2.VideoHeight == 1080 && vh2.MonitorIndex == 1 && vlen == fakeH264.Length
            && vpkt[voff + 4] == 0x67, "Video frame header and payload round-trip");
        Assert(PacketCodec.TryDecodeVideoFrame(PacketCodec.EncodeVideoFrame(vh, null, 0, 0), out vh2, out voff, out vlen) && vlen == 0,
            "Cursor-only video frame (no H.264 bytes) decodes");
        vh.VideoWidth = 1921;
        Assert(!PacketCodec.TryDecodeVideoFrame(PacketCodec.EncodeVideoFrame(vh, fakeH264, 0, fakeH264.Length), out vh2, out voff, out vlen),
            "Odd video sizes are rejected");
        Assert(!PacketCodec.TryDecodeVideoFrame(new byte[10], out vh2, out voff, out vlen), "Truncated video frame rejected");
        Assert(H264Bitstream.ContainsIdr(fakeH264, 0, fakeH264.Length) && !H264Bitstream.ContainsIdr(fakeH264, 0, 8),
            "IDR detection finds NAL type 5 only");

        int gw, gh;
        YuvConverter.GetVideoSize(2560, 1440, 1920, out gw, out gh);
        Assert(gw == 1920 && gh == 1080, "Game mode scales 2560x1440 to 1920x1080");
        YuvConverter.GetVideoSize(1366, 767, 0, out gw, out gh);
        Assert(gw == 1366 && gh == 766, "Native video size is rounded down to even");

        // Colour conversion round trip on a gradient + colour bars
        int w = 320, h = 180;
        byte[] bgra = MakeTestPattern(w, h, 0);
        byte[] nv12 = new byte[w * h * 3 / 2];
        YuvConverter.BgraToNv12(bgra, w, h, w * 4, nv12, w, h);
        byte[] back = new byte[w * h * 4];
        YuvConverter.Nv12ToBgra(nv12, w, 0 + w * h, w, h, back);
        double psnr = Psnr(bgra, back);
        Console.WriteLine("  BGRA -> NV12 -> BGRA PSNR: " + psnr.ToString("0.0") + " dB");
        Assert(psnr > 30, "NV12 colour conversion round trip is accurate (PSNR > 30 dB)");

        byte[] big = MakeTestPattern(640, 360, 0);
        byte[] small = new byte[w * h * 3 / 2];
        YuvConverter.BgraToNv12(big, 640, 360, 640 * 4, small, w, h);
        YuvConverter.Nv12ToBgra(small, w, w * h, w, h, back);
        Assert(Psnr(bgra, back) > 24, "Downscaled NV12 conversion matches the smaller picture");

        // Adaptive bitrate
        var abr = new AdaptiveBitrate(8000000, 1500000);
        long t = 0;
        for (int i = 0; i < 70; i++) { t += 16; abr.OnRtt(i < 10 ? 40 : 300, t); abr.OnFrameSent(2, t); }
        Assert(abr.Bitrate < 8000000, "Rising round-trip time lowers the game-mode bitrate (" + abr.Bitrate + ")");
        for (int i = 0; i < 400; i++) { t += 16; abr.OnFrameSent(400, t); }
        Assert(abr.Bitrate == 1500000 && abr.FrameIntervalMs == AdaptiveBitrate.SlowIntervalMs, "A saturated link hits the floor bitrate and 30 fps");
        for (int i = 0; i < 4000; i++) { t += 16; abr.OnRtt(41, t); abr.OnFrameSent(0.5, t); }
        Assert(abr.Bitrate == 8000000 && abr.FrameIntervalMs == AdaptiveBitrate.NormalIntervalMs, "A calm link climbs back to full bitrate and 60 fps");
        var abr2 = new AdaptiveBitrate(8000000, 1500000);
        abr2.OnFrameSent(300, 1000);
        Assert(abr2.Bitrate < 8000000, "One very slow send reacts immediately");

        // Direct link offer codec
        byte[] tok = DirectLink.NewToken();
        byte[] offerBytes = DirectLink.EncodeOffer(tok, new List<System.Net.IPEndPoint> {
            new System.Net.IPEndPoint(System.Net.IPAddress.Parse("192.168.1.20"), 50123),
            new System.Net.IPEndPoint(System.Net.IPAddress.Parse("127.0.0.1"), 1) });
        byte[] tok2; List<System.Net.IPEndPoint> cands2;
        Assert(DirectLink.TryDecodeOffer(offerBytes, out tok2, out cands2) && cands2.Count == 1 && cands2[0].Port == 50123 && tok2[5] == tok[5],
            "Direct offer round-trips and drops loopback addresses");
        Assert(DirectLink.IsPrivate(System.Net.IPAddress.Parse("100.70.1.1")) && !DirectLink.IsPrivate(System.Net.IPAddress.Parse("84.210.1.1")),
            "CGNAT counts as private, public addresses don't");

        // Controllers
        var gp = new GamepadState { Buttons = 0x1001, LeftTrigger = 7, RightTrigger = 255, ThumbLX = -32768, ThumbLY = 32767, ThumbRX = -1, ThumbRY = 12 };
        int padIdx; GamepadState gp2;
        Assert(GamepadCodec.TryDecode(GamepadCodec.Encode(3, gp), out padIdx, out gp2) && padIdx == 3 && gp2.SameAs(gp), "Controller state round-trips");
        Assert(!GamepadCodec.TryDecode(GamepadCodec.Encode(4, gp), out padIdx, out gp2), "Controller index above 3 rejected");
        if (Environment.OSVersion.Platform == PlatformID.Win32NT)
        {
            bool vigem = VirtualGamepads.IsAvailable();
            Console.WriteLine("  [INFO] ViGEmBus controller driver " + (vigem ? "installed" : "not installed") + " on this PC");
            if (vigem)
            {
                string perr;
                VirtualGamepads vp = VirtualGamepads.TryOpen(out perr);
                Assert(vp != null, "Virtual controller bus opens (" + perr + ")");
                if (vp != null)
                {
                    var probe = new GamepadState { Buttons = 0x5000, LeftTrigger = 200, ThumbLX = 12345 }; // A + X
                    bool seen = false;
                    for (int t2 = 0; t2 < 30 && !seen; t2++)
                    {
                        vp.Submit(0, probe);
                        Thread.Sleep(100);
                        for (int i = 0; i < 4 && !seen; i++)
                        {
                            GamepadState got;
                            if (XInputReader.TryGetState(i, out got) && got.Buttons == probe.Buttons && got.ThumbLX == probe.ThumbLX) seen = true;
                        }
                    }
                    vp.Dispose();
                    Assert(seen, "Virtual Xbox controller shows up in XInput with the sent buttons and stick");
                }
            }
        }

        // Game sound
        int ar, aoff, alen;
        byte[] afr = PacketCodec.EncodeAudioFrame(48000, new byte[] { 1, 2, 3 });
        Assert(PacketCodec.TryDecodeAudioFrame(afr, out ar, out aoff, out alen) && ar == 48000 && alen == 3 && afr[aoff] == 1, "Audio frame packet round-trips");
        Assert(!PacketCodec.TryDecodeAudioFrame(PacketCodec.EncodeAudioFrame(96000, new byte[3]), out ar, out aoff, out alen), "Unsupported audio rates rejected");
        byte[] asc = PcmConverter.AacLcConfig(48000, 2);
        Assert(asc[0] == 0x11 && asc[1] == 0x90, "AAC-LC config for 48 kHz stereo is 11 90");
        var rs = new PcmConverter.StereoResampler(96000, 48000);
        int outFrames = 0;
        for (int chunk = 0; chunk < 10; chunk++)
        {
            var inp = new List<short>();
            for (int i = 0; i < 960; i++) { inp.Add((short)(i * 10)); inp.Add((short)(-i * 10)); }
            outFrames += rs.Process(inp).Count / 2;
        }
        Assert(Math.Abs(outFrames - 4800) <= 2, "Resampler turns 96 kHz into 48 kHz without drifting (" + outFrames + " frames)");
        var floatSrc = new byte[16];
        Buffer.BlockCopy(BitConverter.GetBytes(0.5f), 0, floatSrc, 0, 4);
        Buffer.BlockCopy(BitConverter.GetBytes(-1.0f), 0, floatSrc, 4, 4);
        var st = new List<short>();
        PcmConverter.ToStereo16(floatSrc, 0, 1, 4, 32, true, st);
        Assert(st.Count == 2 && st[0] == 16383 && st[1] == -32767, "Float multichannel audio becomes 16-bit stereo");

        RunAacLoopback();
        RunH264Loopback();
    }

    private static void RunAacLoopback()
    {
        if (Environment.OSVersion.Platform != PlatformID.Win32NT)
        {
            Console.WriteLine("  [SKIP] AAC loopback (needs Windows Media Foundation)");
            return;
        }
        string err;
        AacEncoder enc = AacEncoder.TryCreate(48000, 16000, out err);
        if (enc == null) { Assert(false, "AAC encoder can be created (" + err + ")"); return; }
        AacDecoder dec = AacDecoder.TryCreate(48000, out err);
        if (dec == null) { Assert(false, "AAC decoder can be created (" + err + ")"); enc.Dispose(); return; }
        try
        {
            int frames = 0; long pcmBytes = 0, aacBytes = 0; double energy = 0; long n = 0;
            for (int chunk = 0; chunk < 100; chunk++) // 1 s of 440 Hz in 10 ms chunks
            {
                short[] pcm = new short[960];
                for (int i = 0; i < 480; i++)
                {
                    short v = (short)(Math.Sin(2 * Math.PI * 440 * (chunk * 480 + i) / 48000.0) * 12000);
                    pcm[i * 2] = v; pcm[i * 2 + 1] = v;
                }
                foreach (byte[] f in enc.Encode(pcm, pcm.Length))
                {
                    frames++;
                    aacBytes += f.Length;
                    byte[] outPcm = dec.Decode(f, 0, f.Length);
                    pcmBytes += outPcm.Length;
                    for (int i = 0; i + 1 < outPcm.Length; i += 2) { short v = (short)(outPcm[i] | (outPcm[i + 1] << 8)); energy += (double)v * v; n++; }
                }
            }
            double rms = n > 0 ? Math.Sqrt(energy / n) : 0;
            Console.WriteLine(string.Format("  AAC: {0} frames, {1:0.0} KB/s, decoded {2} ms, RMS {3:0}", frames, aacBytes / 1024.0, pcmBytes / 192, rms));
            Assert(frames >= 40, "AAC encoder produces about 47 frames per second");
            Assert(pcmBytes / 192 >= 800, "AAC frames decode back to PCM");
            Assert(rms > 5000 && rms < 12000, "Decoded sound has the tone's loudness");

            string capErr;
            LoopbackCapture cap = LoopbackCapture.TryCreate(out capErr);
            if (cap == null) Console.WriteLine("  [INFO] No sound output device to capture: " + capErr);
            else
            {
                Console.WriteLine("  Loopback device: " + cap.SampleRate + " Hz, " + cap.Channels + " ch, " + cap.BitsPerSample + "-bit" + (cap.IsFloat ? " float" : ""));
                var got = new List<short>();
                Thread.Sleep(100);
                Assert(cap.Read(got), "Sound loopback capture reads from the default output device");
                cap.Dispose();
            }
        }
        catch (Exception ex) { Assert(false, "AAC loopback threw: " + ex.Message); }
        finally { dec.Dispose(); enc.Dispose(); }
    }

    private static byte[] MakeTestPattern(int w, int h, int shift)
    {
        byte[] p = new byte[w * h * 4];
        for (int y = 0; y < h; y++)
            for (int x = 0; x < w; x++)
            {
                int i = (y * w + x) * 4;
                int bar = ((x + shift) * 8 / w) % 8;
                p[i] = (byte)((bar & 1) != 0 ? 230 : (x * 255 / w));
                p[i + 1] = (byte)((bar & 2) != 0 ? 210 : (y * 255 / h));
                p[i + 2] = (byte)((bar & 4) != 0 ? 200 : ((x + y) * 255 / (w + h)));
                p[i + 3] = 255;
            }
        return p;
    }

    private static double Psnr(byte[] a, byte[] b)
    {
        double se = 0; long n = 0;
        for (int i = 0; i < a.Length; i += 4)
            for (int c = 0; c < 3; c++) { double d = a[i + c] - b[i + c]; se += d * d; n++; }
        double mse = se / n;
        return mse <= 0 ? 99 : 10 * Math.Log10(255.0 * 255.0 / mse);
    }

    /// <summary>Encodes a moving pattern with the real Media Foundation encoder(s) and decodes it again. Windows only.</summary>
    private static void RunH264Loopback()
    {
        if (Environment.OSVersion.Platform != PlatformID.Win32NT)
        {
            Console.WriteLine("  [SKIP] H.264 loopback (needs Windows Media Foundation)");
            return;
        }
        foreach (bool hw in new[] { true, false })
        {
            string err;
            int w = 1280, h = 720;
            H264Encoder enc = H264Encoder.TryCreate(w, h, 60, 6000000, hw, out err);
            if (enc == null)
            {
                if (!hw && !H264Encoder.IsAvailable())
                    Console.WriteLine("  [SKIP] No H.264 encoder on this PC (" + err + ")");
                else if (hw)
                    Console.WriteLine("  [INFO] Hardware encoder not used: " + err);
                else
                    Assert(false, "Software H.264 encoder can be created (" + err + ")");
                continue;
            }
            if (hw && !enc.IsHardware)
            {
                Console.WriteLine("  [INFO] No working hardware H.264 encoder; software encoder chosen");
                enc.Dispose();
                continue;
            }
            Console.WriteLine("  Encoder: " + enc.Name + (enc.IsHardware ? " (hardware)" : ""));
            H264Decoder dec = H264Decoder.TryCreate(out err);
            if (dec == null) { Assert(false, "H.264 decoder can be created (" + err + ")"); enc.Dispose(); continue; }
            try
            {
                byte[] nv12 = new byte[w * h * 3 / 2];
                byte[] outBgra = new byte[w * h * 4];
                int frames = 60, decoded = 0, firstOutput = -1;
                long bytes = 0;
                bool firstWasIdr = false, gotIdrAfterForce = false;
                double lastPsnr = 0;
                byte[] lastSrc = null;
                var sw = System.Diagnostics.Stopwatch.StartNew();
                long encodeTicks = 0;
                for (int f = 0; f < frames; f++)
                {
                    byte[] src = MakeTestPattern(w, h, f * 8);
                    YuvConverter.BgraToNv12(src, w, h, w * 4, nv12, w, h);
                    if (f == 40) enc.ForceKeyframe();
                    long t0 = sw.ElapsedTicks;
                    byte[] es = enc.Encode(nv12);
                    encodeTicks += sw.ElapsedTicks - t0;
                    if (es == null || es.Length == 0) continue;
                    bytes += es.Length;
                    bool idr = H264Bitstream.ContainsIdr(es, 0, es.Length);
                    if (firstOutput < 0) { firstOutput = f; firstWasIdr = idr; }
                    if (f >= 40 && f <= 43 && idr) gotIdrAfterForce = true;
                    DecodedFrame df = dec.Decode(es, 0, es.Length);
                    if (df != null && df.CodedWidth >= w && df.CodedHeight >= h)
                    {
                        decoded++;
                        YuvConverter.Nv12ToBgra(df.Nv12, df.Stride, df.UvOffset, w, h, outBgra);
                        lastSrc = src;
                        lastPsnr = Psnr(src, outBgra);
                    }
                }
                double ms = sw.Elapsed.TotalMilliseconds / frames;
                string tag = enc.IsHardware ? "hardware" : "software";
                double encMs = encodeTicks * 1000.0 / System.Diagnostics.Stopwatch.Frequency / frames;
                Console.WriteLine(string.Format("  {0}: {1} frames in, first output at frame {2}, {3} decoded, {4:0} KB total, {5:0.0} ms/frame loop, {7:0.0} ms/frame encode, last PSNR {6:0.0} dB",
                    tag, frames, firstOutput, decoded, bytes / 1024.0, ms, lastPsnr, encMs));
                Assert(encMs < 16, "H.264 " + tag + " encoder keeps up with 60 fps at 720p (" + encMs.ToString("0.0") + " ms/frame)");
                Assert(firstOutput >= 0 && firstOutput <= 2, "H.264 " + tag + " encoder outputs with low latency");
                Assert(firstWasIdr, "H.264 " + tag + " stream starts with an IDR frame");
                Assert(decoded >= frames - 5, "H.264 " + tag + " frames decode one-for-one");
                Assert(lastSrc != null && lastPsnr > 28, "H.264 " + tag + " decoded picture matches the source (PSNR > 28 dB)");
                Assert(gotIdrAfterForce, "H.264 " + tag + " encoder honours a keyframe request");
            }
            catch (Exception ex)
            {
                Assert(false, "H.264 loopback threw: " + ex.Message);
            }
            finally
            {
                dec.Dispose();
                enc.Dispose();
            }
        }
    }

    // 15. SPAKE2 PIN-authenticated key exchange, replay-protected session cipher, and wrong-PIN throttling
    private static string ToHex(byte[] b) { return BitConverter.ToString(b).Replace("-", "").ToLowerInvariant(); }

    private static bool RunHandshake(string hostId, string hostPin, string viewerId, string viewerPin,
        out E2ESessionCipher hostCipher, out E2ESessionCipher viewerCipher)
    {
        hostCipher = null;
        viewerCipher = null;
        var viewer = RemoteHandshake.ForViewer(viewerId, viewerPin);
        var host = RemoteHandshake.ForHost(hostId, RemoteHandshake.DerivePinScalar(hostId, hostPin));
        HandshakeMessageType t;
        byte[] body, hostShare, viewerConfirm, hostConfirm;
        if (!RemoteHandshake.TryDecode(viewer.CreateViewerShare(), out t, out body) || t != HandshakeMessageType.ViewerShare) return false;
        if (!host.TryHandleViewerShare(body, out hostShare)) return false;
        if (!RemoteHandshake.TryDecode(hostShare, out t, out body) || t != HandshakeMessageType.HostShare) return false;
        if (!viewer.TryHandleHostShare(body, out viewerConfirm)) return false;
        if (!RemoteHandshake.TryDecode(viewerConfirm, out t, out body) || t != HandshakeMessageType.ViewerConfirm) return false;
        if (!host.TryHandleViewerConfirm(body, out hostConfirm, out hostCipher)) return false;
        if (!RemoteHandshake.TryDecode(hostConfirm, out t, out body) || t != HandshakeMessageType.HostConfirm) return false;
        return viewer.TryHandleHostConfirm(body, out viewerCipher);
    }

    private static void RunRemoteSecurityTests()
    {
        // RFC 9382 Appendix B, SPAKE2-P256-SHA256-HKDF-HMAC test vector 1 (A = "server", B = "client")
        var w = P256Point.Hex("2ee57912099d31560b3a44b1184b9b4866e904c49d12ac5042c97dca461b1a5f");
        var x = P256Point.Hex("43dd0fd7215bdcb482879fca3220c6a968e66d70b1356cac18bb26c84a78d729");
        var y = P256Point.Hex("dcb60106f276b02606d8ef0a328c02e4b629f84f89786af5befb0bc75b6e66be");
        byte[] idA = System.Text.Encoding.ASCII.GetBytes("server");
        byte[] idB = System.Text.Encoding.ASCII.GetBytes("client");
        var spA = new Spake2(true, idA, idB, w, x);
        var spB = new Spake2(false, idA, idB, w, y);
        bool finished = spA.TryFinish(spB.MyShare) && spB.TryFinish(spA.MyShare);
        Assert(finished && ToHex(spA.Ke) == "0e0672dc86f8e45565d338b0540abe69" && ToHex(spB.Ke) == ToHex(spA.Ke),
            "SPAKE2-P256 matches RFC 9382 test vector: Ke");
        Assert(finished && ToHex(spA.KcA) == "00c12546835755c86d8c0db7851ae86f" && ToHex(spA.KcB) == "a9fa3406c3b781b93d804485430ca27a",
            "SPAKE2-P256 matches RFC 9382 test vector: KcA / KcB");
        Assert(finished && ToHex(spA.ConfirmationA()) == "58ad4aa88e0b60d5061eb6b5dd93e80d9c4f00d127c65b3b35b1b5281fee38f0" &&
               ToHex(spB.ConfirmationB()) == "d3e2e547f1ae04f2dbdbf0fc4b79f8ecff2dff314b5d32fe9fcef2fb26dc459b",
            "SPAKE2-P256 matches RFC 9382 test vector: A conf / B conf");
        Assert(finished && spA.VerifyPeerConfirmation(spB.ConfirmationB()) && spB.VerifyPeerConfirmation(spA.ConfirmationA()),
            "SPAKE2 confirmations verify on both sides");

        Assert(ToHex(P256Point.G.Multiply(x).EncodeUncompressed()) ==
               "04bd5eec6695a3d78cda026f832d8a65292948f3243bd99c4776308feab14aaba5331d5ab95b812d481af23a9d46722454420ccc70b5d257f248456041e1db30a0",
            "P-256 scalar multiplication matches OpenSSL");
        byte[] offCurve = P256Point.G.EncodeUncompressed();
        offCurve[64] ^= 0x01;
        Assert(P256Point.Decode(offCurve) == null && P256Point.Decode(new byte[65]) == null && P256Point.Decode(new byte[10]) == null,
            "P-256 decoder rejects off-curve, zero and malformed points");
        var vBad = RemoteHandshake.ForViewer("482 915 307", "739412");
        byte[] ignored;
        Assert(!vBad.TryHandleHostShare(offCurve, out ignored), "Handshake rejects an invalid peer share (invalid-curve attack)");

        // Full handshake with matching PIN
        E2ESessionCipher hostC, viewerC;
        bool okHs = RunHandshake("482 915 307", "739412", "482915307", "739412", out hostC, out viewerC);
        Assert(okHs && hostC != null && viewerC != null, "SPAKE2 handshake succeeds with matching Partner ID + PIN");
        if (okHs)
        {
            byte[] sampleJpeg = new byte[] { 0xFF, 0xD8, 0xFF, 0xE0, 1, 2, 3, 4 };
            byte[] frame = hostC.EncryptPacket(RemotePacketType.ScreenFrame, PacketCodec.EncodeScreenFrame(1920, 1080, sampleJpeg));
            RemotePacketType decType;
            byte[] decPayload;
            Assert(viewerC.TryDecryptPacket(frame, out decType, out decPayload) && decType == RemotePacketType.ScreenFrame,
                "Session cipher decrypts host -> viewer ScreenFrame");
            int rw, rh; byte[] rjpg;
            Assert(PacketCodec.TryDecodeScreenFrame(decPayload, out rw, out rh, out rjpg) && rw == 1920 && rh == 1080 && rjpg.Length == sampleJpeg.Length,
                "ScreenFrame codec round-trips dimensions and JPEG bytes");

            byte[] click0 = viewerC.EncryptPacket(RemotePacketType.MouseEvent, PacketCodec.EncodeMouseEvent(RemoteMouseAction.LeftDown, 100, 200, 0));
            byte[] click1 = viewerC.EncryptPacket(RemotePacketType.MouseEvent, PacketCodec.EncodeMouseEvent(RemoteMouseAction.LeftUp, 100, 200, 0));
            Assert(!hostC.TryDecryptPacket(click1, out decType, out decPayload), "Out-of-order input packet rejected");
            Assert(hostC.TryDecryptPacket(click0, out decType, out decPayload) && decType == RemotePacketType.MouseEvent,
                "In-order input packet 0 accepted");
            Assert(hostC.TryDecryptPacket(click1, out decType, out decPayload), "In-order input packet 1 accepted");
            Assert(!hostC.TryDecryptPacket(click0, out decType, out decPayload) && !hostC.TryDecryptPacket(click1, out decType, out decPayload),
                "Replayed input packets rejected");

            byte[] reflected = hostC.EncryptPacket(RemotePacketType.KeyEvent, PacketCodec.EncodeKeyEvent(false, 0x41));
            Assert(!hostC.TryDecryptPacket(reflected, out decType, out decPayload),
                "Host rejects its own packet reflected back (directional keys)");

            byte[] tampered = viewerC.EncryptPacket(RemotePacketType.KeyEvent, PacketCodec.EncodeKeyEvent(false, 0x41));
            tampered[3] ^= 0x01; // flip a sequence-number bit
            Assert(!hostC.TryDecryptPacket(tampered, out decType, out decPayload), "Tampered sequence number rejected by HMAC");
            tampered = viewerC.EncryptPacket(RemotePacketType.KeyEvent, PacketCodec.EncodeKeyEvent(false, 0x41));
            tampered[30] ^= 0xFF;
            Assert(!hostC.TryDecryptPacket(tampered, out decType, out decPayload), "Tampered ciphertext rejected by HMAC");

            // A second session with the same PIN gets fresh keys: recorded packets can't be replayed into it.
            E2ESessionCipher hostC2, viewerC2;
            byte[] recorded = viewerC.EncryptPacket(RemotePacketType.KeyEvent, PacketCodec.EncodeKeyEvent(false, 0x0D));
            Assert(RunHandshake("482915307", "739412", "482915307", "739412", out hostC2, out viewerC2) &&
                   !hostC2.TryDecryptPacket(recorded, out decType, out decPayload),
                "Packet recorded in one session is rejected in the next session (fresh keys per session)");
        }

        // Wrong PIN: host refuses the viewer's confirmation and never sends its own
        {
            var viewer = RemoteHandshake.ForViewer("482915307", "000000");
            var host = RemoteHandshake.ForHost("482915307", RemoteHandshake.DerivePinScalar("482915307", "739412"));
            HandshakeMessageType t; byte[] body, hostShare, viewerConfirm, hostConfirm;
            E2ESessionCipher c;
            RemoteHandshake.TryDecode(viewer.CreateViewerShare(), out t, out body);
            bool shareOk = host.TryHandleViewerShare(body, out hostShare);
            RemoteHandshake.TryDecode(hostShare, out t, out body);
            bool confirmBuilt = viewer.TryHandleHostShare(body, out viewerConfirm);
            RemoteHandshake.TryDecode(viewerConfirm, out t, out body);
            bool accepted = host.TryHandleViewerConfirm(body, out hostConfirm, out c);
            Assert(shareOk && confirmBuilt && !accepted && hostConfirm == null && c == null,
                "Wrong PIN rejected by host, which reveals no confirmation of its own");
            Assert(!host.TryHandleViewerConfirm(body, out hostConfirm, out c), "Each handshake allows exactly one PIN guess");
        }

        E2ESessionCipher hx, vx;
        Assert(!RunHandshake("482915307", "739412", "482915308", "739412", out hx, out vx),
            "Handshake fails when Partner IDs differ even with the same PIN");

        HandshakeMessageType ht; byte[] hb;
        Assert(!RemoteHandshake.TryDecode(new byte[] { 1, 2, 3, 4, 5, 6, 7, 8 }, out ht, out hb),
            "Non-handshake frames (e.g. outdated 0.0.7 viewer) are not parsed as handshake messages");
        HandshakeErrorCode ec; int retry;
        Assert(RemoteHandshake.TryDecode(RemoteHandshake.EncodeError(HandshakeErrorCode.LockedOut, 120), out ht, out hb) &&
               ht == HandshakeMessageType.Error && RemoteHandshake.TryDecodeError(hb, out ec, out retry) &&
               ec == HandshakeErrorCode.LockedOut && retry == 120,
            "Handshake error message round-trips code and retry-after");
        {
            var k = new byte[32]; new Random(7).NextBytes(k);
            byte[] stale;
            using (var c = new E2ESessionCipher(k, new byte[32], true))
                stale = c.EncryptPacket(RemotePacketType.HostMacAddresses, WakeOnLan.EncodeList(new[] { "00-1A-2B-3C-4D-5E" }));
            byte[] futureVersion = RemoteHandshake.EncodeError(HandshakeErrorCode.LockedOut, 1);
            futureVersion[4] = 99;
            Assert(!RemoteHandshake.HasHandshakeMagic(stale) && RemoteHandshake.HasHandshakeMagic(futureVersion) &&
                   RemoteHandshake.HasHandshakeMagic(RemoteHandshake.EncodeError(HandshakeErrorCode.WrongPin, 0)) &&
                   !RemoteHandshake.HasHandshakeMagic(null) && !RemoteHandshake.HasHandshakeMagic(new byte[] { 0x4F, 0x4C }),
                "Viewer tells a leftover encrypted packet from a handshake frame of any version");
        }

        // Host-side wrong-PIN limiter with a fake clock
        DateTime now = new DateTime(2026, 1, 1, 0, 0, 0, DateTimeKind.Utc);
        var limiter = new PinAttemptLimiter(5, TimeSpan.FromSeconds(30), TimeSpan.FromMinutes(30), () => now);
        TimeSpan rem;
        TimeSpan last = TimeSpan.Zero;
        for (int i = 0; i < 4; i++) last = limiter.RecordFailure();
        Assert(last == TimeSpan.Zero && !limiter.IsLockedOut(out rem), "First 4 wrong PINs do not lock the host");
        last = limiter.RecordFailure();
        Assert(last == TimeSpan.FromSeconds(30) && limiter.IsLockedOut(out rem) && rem == TimeSpan.FromSeconds(30),
            "5th wrong PIN locks new attempts for 30 s");
        now = now.AddSeconds(31);
        Assert(!limiter.IsLockedOut(out rem), "Lockout expires");
        Assert(limiter.RecordFailure() == TimeSpan.FromSeconds(60), "Next wrong PIN doubles the lockout to 60 s");
        for (int i = 0; i < 20; i++) last = limiter.RecordFailure();
        Assert(last == TimeSpan.FromMinutes(30), "Lockout is capped at 30 minutes");
        limiter.RecordSuccess();
        Assert(!limiter.IsLockedOut(out rem) && limiter.Failures == 0, "Correct PIN resets the limiter");
    }

    // 16. Live remote-control handshake: real ScreenHostEngine <-> Node relay <-> scripted viewer
    private sealed class MockViewer : IDisposable
    {
        private readonly System.Net.WebSockets.ClientWebSocket _ws = new System.Net.WebSockets.ClientWebSocket();
        public readonly List<string> Texts = new List<string>();
        public int StrayFramesSkipped;

        /// <summary>
        /// Connects like a viewer. After a session ends the host re-joins its relay room, and until it has the relay
        /// answers 404 ("Unable to connect to the remote server"), so retry for a few seconds as the app does.
        /// </summary>
        public static async Task<MockViewer> ConnectAsync(string relayUrl, string secret, string partnerId)
        {
            for (int attempt = 1; ; attempt++)
            {
                try { return await ConnectOnceAsync(relayUrl, secret, partnerId).ConfigureAwait(false); }
                catch (System.Net.WebSockets.WebSocketException)
                {
                    if (attempt >= 20) throw;
                }
                await Task.Delay(250).ConfigureAwait(false);
            }
        }

        private static async Task<MockViewer> ConnectOnceAsync(string relayUrl, string secret, string partnerId)
        {
            var v = new MockViewer();
            if (!string.IsNullOrEmpty(secret)) v._ws.Options.SetRequestHeader("X-Relay-Secret", secret);
            string err;
            string norm = RelayHelper.NormalizeAndValidateRelayUrl(relayUrl, out err);
            try
            {
                await v._ws.ConnectAsync(RelayHelper.BuildWsEndpoint(norm, "client", RemoteProtocol.DeriveRelayRoomToken(partnerId)), System.Threading.CancellationToken.None).ConfigureAwait(false);
            }
            catch (Exception ex)
            {
                // ClientWebSocket says only "Unable to connect"; the inner exception has the HTTP status
                string why = ex.Message;
                for (Exception inner = ex.InnerException; inner != null; inner = inner.InnerException) why += " / " + inner.Message;
                v.Dispose();
                throw new System.IO.IOException("Viewer could not join the relay room: " + why, ex);
            }
            return v;
        }

        public Task SendAsync(byte[] data)
        {
            return _ws.SendAsync(new ArraySegment<byte>(data), System.Net.WebSockets.WebSocketMessageType.Binary, true, System.Threading.CancellationToken.None);
        }

        /// <summary>Next binary message, or null when the socket closes or times out. Text messages are collected.</summary>
        public async Task<byte[]> ReceiveBinaryAsync(int timeoutMs)
        {
            byte[] buf = new byte[1 << 20];
            using (var cts = new System.Threading.CancellationTokenSource(timeoutMs))
            {
                try
                {
                    while (true)
                    {
                        var ms = new MemoryStream();
                        System.Net.WebSockets.WebSocketReceiveResult res;
                        do
                        {
                            res = await _ws.ReceiveAsync(new ArraySegment<byte>(buf), cts.Token).ConfigureAwait(false);
                            if (res.MessageType == System.Net.WebSockets.WebSocketMessageType.Close) return null;
                            ms.Write(buf, 0, res.Count);
                        } while (!res.EndOfMessage);
                        if (res.MessageType == System.Net.WebSockets.WebSocketMessageType.Text)
                            Texts.Add(System.Text.Encoding.UTF8.GetString(ms.ToArray()));
                        else
                            return ms.ToArray();
                    }
                }
                catch { return null; }
            }
        }

        public void Dispose() { try { _ws.Abort(); _ws.Dispose(); } catch { } }
    }

    private static async Task<string> RunViewerHandshakeAsync(MockViewer v, string partnerId, string pin, Func<E2ESessionCipher, Task> onSession)
    {
        var hs = RemoteHandshake.ForViewer(partnerId, pin);
        await v.SendAsync(hs.CreateViewerShare()).ConfigureAwait(false);
        HandshakeMessageType t; byte[] body; HandshakeErrorCode code; int retry;
        byte[] msg = await v.ReceiveBinaryAsync(15000).ConfigureAwait(false);
        // Like the real viewer: skip leftover encrypted packets meant for the viewer before us.
        for (int stray = 0; msg != null && !RemoteHandshake.HasHandshakeMagic(msg) && stray < 32; stray++)
        {
            v.StrayFramesSkipped++;
            msg = await v.ReceiveBinaryAsync(15000).ConfigureAwait(false);
        }
        if (msg == null || !RemoteHandshake.TryDecode(msg, out t, out body)) return "no-host-share";
        if (t == HandshakeMessageType.Error) { RemoteHandshake.TryDecodeError(body, out code, out retry); return "error:" + code; }
        byte[] confirm;
        if (t != HandshakeMessageType.HostShare || !hs.TryHandleHostShare(body, out confirm)) return "bad-host-share";
        await v.SendAsync(confirm).ConfigureAwait(false);
        msg = await v.ReceiveBinaryAsync(15000).ConfigureAwait(false);
        if (msg == null || !RemoteHandshake.TryDecode(msg, out t, out body)) return "no-host-confirm";
        if (t == HandshakeMessageType.Error) { RemoteHandshake.TryDecodeError(body, out code, out retry); return "error:" + code; }
        E2ESessionCipher cipher;
        if (t != HandshakeMessageType.HostConfirm || !hs.TryHandleHostConfirm(body, out cipher)) return "bad-host-confirm";
        await onSession(cipher).ConfigureAwait(false);
        return "ok";
    }

    private static void RunEmbeddedRelayTests()
    {
        string pErr;
        string pin = new string('a', 64);
        Assert(RelayHelper.NormalizeAndValidateRelayUrl("wss://203.0.113.5:8443#sha256=" + pin.ToUpperInvariant(), out pErr) == "wss://203.0.113.5:8443/ws#sha256=" + pin,
            "Relay URL keeps a certificate pin (lower-cased)");
        Assert(RelayHelper.NormalizeAndValidateRelayUrl("wss://203.0.113.5#sha256=abc", out pErr) == null && pErr != null,
            "Malformed certificate pin rejected");
        Assert(RelayHelper.NormalizeAndValidateRelayUrl("ws://127.0.0.1:1#sha256=" + pin, out pErr) == null && pErr != null,
            "Certificate pin needs wss://");
        Assert(RelayHelper.StripPin("wss://h/ws#sha256=" + pin) == "wss://h/ws" && RelayHelper.GetPin("wss://h/ws#sha256=" + pin) == pin &&
            RelayHelper.GetPin("wss://h/ws") == null, "Pin stripped for connecting");
        Assert(RelayHelper.BuildWsEndpoint("wss://h/ws#sha256=" + pin, "host", "r").ToString() == "wss://h/ws?role=host&room=r",
            "WebSocket endpoint has no pin fragment");
        string scU, scS, scE;
        Assert(RelayHelper.TryParseSetupCode(RelayHelper.BuildSetupCode(RelayHosting.BuildRelayUrl("203.0.113.5", 8443, pin), "s"), out scU, out scS, out scE) &&
            scU == "wss://203.0.113.5:8443/ws#sha256=" + pin, "Setup code carries the hosted relay's pin");
        Assert(RelayHosting.BuildRelayUrl("relay.example.org", 443, pin) == "wss://relay.example.org/ws#sha256=" + pin, "Port 443 left out of hosted relay URL");
        Assert(RelayHosting.NormalizePublicAddress(" https://MyHome.duckdns.org/ ") == "myhome.duckdns.org" &&
            RelayHosting.NormalizePublicAddress("bad host") == null && RelayHosting.NormalizePublicAddress("1.2.3.4") == "1.2.3.4",
            "Hosted relay internet address validated");
        Assert(RelayHosting.IsPrivate(System.Net.IPAddress.Parse("192.168.1.5")) && RelayHosting.IsPrivate(System.Net.IPAddress.Parse("100.64.0.1")) &&
            !RelayHosting.IsPrivate(System.Net.IPAddress.Parse("203.0.113.5")), "Private / carrier NAT addresses recognized");

        System.Security.Cryptography.X509Certificates.X509Certificate2 cert = null;
        try { cert = RelayHosting.CreateCertificate(); }
        catch (Exception ex) { Console.WriteLine("  [INFO] Self-signed certificate not available here (" + ex.GetType().Name + "); testing the built-in relay without TLS"); }

        string secret = "embedded-secret-42";
        using (var relay = new EmbeddedRelayServer(new EmbeddedRelayOptions { Port = 0, Secret = secret, Certificate = cert, LoopbackOnly = true, ClientJoinsPerMin = 0 }))
        {
            relay.Start();
            string url;
            if (cert != null)
            {
                string realPin = RelayHelper.CertificatePin(cert);
                Assert(realPin.Length == 64, "Certificate pin is a SHA-256 hash");
                string unpinned = RelayHelper.CheckRelayAsync("wss://127.0.0.1:" + relay.Port, secret).GetAwaiter().GetResult();
                Assert(unpinned != null, "Self-signed relay certificate refused without a pin");
                string wrongPin = RelayHelper.CheckRelayAsync("wss://127.0.0.1:" + relay.Port + "#sha256=" + new string('0', 64), secret).GetAwaiter().GetResult();
                Assert(wrongPin != null, "Self-signed relay certificate refused with the wrong pin");
                Assert(RelayHosting.ProbeRelayHealth("127.0.0.1", relay.Port, realPin, 5000), "Port probe reaches the hosted relay with its pin");
                Assert(!RelayHosting.ProbeRelayHealth("127.0.0.1", relay.Port, new string('1', 64), 5000), "Port probe refuses a relay with another certificate");
                Assert(!RelayHosting.ProbeRelayHealth("127.0.0.1", 1, realPin, 2000), "Port probe fails on a closed port");
                url = RelayHosting.BuildRelayUrl("127.0.0.1", relay.Port, realPin);
            }
            else
            {
                url = "ws://127.0.0.1:" + relay.Port;
            }
            Assert(RunLiveRelayE2ETest(url, secret).GetAwaiter().GetResult(), "Built-in relay: E2E packets round-trip host <-> viewer");
            Assert(RunBadSecretTest(url, "wrong-secret").GetAwaiter().GetResult(), "Built-in relay: wrong secret rejected");
            Assert(RunHostLeftTest(url, secret).GetAwaiter().GetResult(), "Built-in relay: viewer told peer_left when the host leaves");
            RunLiveRemoteControlTests(url, secret);
            Assert(relay.ActiveRooms == 0 || relay.ActiveRooms < 3, "Built-in relay: rooms cleaned up");
        }
    }

    private static void RunLiveRemoteControlTests(string relayUrl, string secret)
    {
        Assert(RelayHelper.CheckRelayAsync(relayUrl, secret).GetAwaiter().GetResult() == null,
            "Check Relay: live relay accepts the right secret");
        string wrongSecret = RelayHelper.CheckRelayAsync(relayUrl, secret + "-wrong").GetAwaiter().GetResult();
        Assert(wrongSecret != null && wrongSecret.Contains("secret"), "Check Relay: wrong secret reported (" + wrongSecret + ")");
        string offline = RelayHelper.CheckRelayAsync("ws://127.0.0.1:1", secret).GetAwaiter().GetResult();
        Assert(offline != null && offline.StartsWith("Could not reach"), "Check Relay: offline relay reported");
        string partnerId = RemoteProtocol.GeneratePartnerId();
        string pin = "739412";
        var host = new ScreenHostEngine(relayUrl, partnerId, pin, secret, name => Task.FromResult(true));
        if (Environment.OSVersion.Platform != PlatformID.Win32NT) host.StreamScreen = false; // no desktop to capture
        host.AllowUpnp = false; // tests never touch the router
        try
        {
            host.StartAsync().GetAwaiter().GetResult();

            // Correct PIN: handshake, encrypted AuthHello, host approves
            string authResult = null;
            byte[] recordedHello = null;
            bool replayEndedSession = false;
            using (var v = MockViewer.ConnectAsync(relayUrl, secret, partnerId).GetAwaiter().GetResult())
            {
                string r = RunViewerHandshakeAsync(v, partnerId, pin, async cipher =>
                {
                    recordedHello = cipher.EncryptPacket(RemotePacketType.AuthHello, System.Text.Encoding.UTF8.GetBytes("TestViewer"));
                    await v.SendAsync(recordedHello).ConfigureAwait(false);
                    byte[] reply = await v.ReceiveBinaryAsync(15000).ConfigureAwait(false);
                    RemotePacketType type; byte[] payload;
                    if (reply != null && cipher.TryDecryptPacket(reply, out type, out payload) && type == RemotePacketType.AuthResult)
                        authResult = payload.Length > 0 && payload[0] == 1 ? "accepted" : "declined";

                    // Replay the recorded AuthHello: the host must treat it as tampering and drop the viewer.
                    await v.SendAsync(recordedHello).ConfigureAwait(false);
                    for (int i = 0; i < 200; i++)
                    {
                        byte[] m = await v.ReceiveBinaryAsync(15000).ConfigureAwait(false);
                        if (m == null) { replayEndedSession = v.Texts.Exists(x => x.Contains("peer_left")); break; }
                    }
                }).GetAwaiter().GetResult();
                Assert(r == "ok", "Live SPAKE2 handshake with host engine over relay succeeds with correct PIN (" + r + ")");
                Assert(authResult == "accepted", "Host accepts encrypted AuthHello after PIN-authenticated key exchange");
                Assert(replayEndedSession, "Host ends the session when a captured packet is replayed");
            }

            // Game mode end to end (Windows: real Desktop Duplication capture + Media Foundation encoder)
            if (Environment.OSVersion.Platform == PlatformID.Win32NT && H264Encoder.IsAvailable())
            {
                uint capsSeen = 0;
                string exitReason = "timeout";
                var typeLog = new StringBuilder();
                int videoFrames = 0, decodedFrames = 0, keyframes = 0;
                string videoNote = "";
                using (var v = MockViewer.ConnectAsync(relayUrl, secret, partnerId).GetAwaiter().GetResult())
                {
                    string r = RunViewerHandshakeAsync(v, partnerId, pin, async cipher =>
                    {
                        RemotePacketType type; byte[] payload;
                        await v.SendAsync(cipher.EncryptPacket(RemotePacketType.AuthHello, System.Text.Encoding.UTF8.GetBytes("GameViewer"))).ConfigureAwait(false);
                        byte[] auth = await v.ReceiveBinaryAsync(15000).ConfigureAwait(false);
                        // The cipher checks sequence numbers, so the AuthResult must be decrypted too
                        if (auth == null || !cipher.TryDecryptPacket(auth, out type, out payload) || type != RemotePacketType.AuthResult) { exitReason = "no AuthResult"; return; }
                        await v.SendAsync(cipher.EncryptPacket(RemotePacketType.ControlCommand, new byte[] { RemoteControlCommand.EnableRegionUpdates })).ConfigureAwait(false);
                        bool videoRequested = false;
                        string decErr;
                        H264Decoder dec = H264Decoder.TryCreate(out decErr);
                        var sw = System.Diagnostics.Stopwatch.StartNew();
                        long firstVideoMs = -1;
                        try
                        {
                            while (sw.ElapsedMilliseconds < 8000)
                            {
                                byte[] m = await v.ReceiveBinaryAsync(5000).ConfigureAwait(false);
                                if (m == null) { exitReason = "no packet (" + string.Join("|", v.Texts.ToArray()) + ")"; break; }
                                if (!cipher.TryDecryptPacket(m, out type, out payload)) { exitReason = "decrypt failed (" + m.Length + " bytes)"; break; }
                                typeLog.Append((int)type).Append(' ');
                                if (type == RemotePacketType.HostCapabilities)
                                {
                                    uint c;
                                    PacketCodec.TryDecodeHostCapabilities(payload, out c);
                                    capsSeen |= c;
                                    if ((c & HostCapability.VideoH264) != 0 && !videoRequested)
                                    {
                                        videoRequested = true;
                                        await v.SendAsync(cipher.EncryptPacket(RemotePacketType.ControlCommand, new byte[] { RemoteControlCommand.EnableVideo })).ConfigureAwait(false);
                                    }
                                }
                                else if (type == RemotePacketType.VideoFrame)
                                {
                                    VideoFrameHeader vh; int off, len;
                                    if (!PacketCodec.TryDecodeVideoFrame(payload, out vh, out off, out len) || len == 0) continue;
                                    if (firstVideoMs < 0) firstVideoMs = sw.ElapsedMilliseconds;
                                    videoFrames++;
                                    if (vh.IsKeyframe) keyframes++;
                                    if (dec != null && dec.Decode(payload, off, len) != null) decodedFrames++;
                                    videoNote = vh.VideoWidth + "x" + vh.VideoHeight + " from " + vh.SourceWidth + "x" + vh.SourceHeight;
                                    if (videoFrames >= 15 && sw.ElapsedMilliseconds - firstVideoMs > 1000) break;
                                }
                            }
                        }
                        finally { if (dec != null) dec.Dispose(); }
                    }).GetAwaiter().GetResult();
                    string tl = typeLog.ToString();
                    Console.WriteLine("  Game mode live diag: handshake=" + r + ", exit=" + exitReason + ", packet types: " + (tl.Length > 300 ? tl.Substring(0, 300) + "..." : tl));
                    Console.WriteLine("  Game mode live: " + videoFrames + " video frames (" + keyframes + " keyframes, " + decodedFrames + " decoded) " + videoNote
                        + ", encoder: " + (host.VideoEncoderName ?? "-"));
                    Console.WriteLine("  Game mode host: " + host.VideoDiagnostics);
                    Assert(r == "ok" && (capsSeen & HostCapability.RelativeMouse) != 0 && (capsSeen & HostCapability.VideoH264) != 0,
                        "Host announces relative mouse and H.264 game mode");
                    Assert((capsSeen & HostCapability.VideoActive) != 0, "Host confirms game mode is active");
                    Assert(keyframes >= 1 && videoFrames >= 2, "Host streams H.264 game-mode frames starting with a keyframe");
                    Assert(decodedFrames >= 1, "Viewer-side decoder decodes the host's game-mode stream");
                }
            }

            // Direct link: viewer connects straight to the host, both switch off the relay, packets flow both ways
            {
                string hostGotClip = null;
                Action<string> clipHandler = t => hostGotClip = t;
                host.ClipboardTextReceived += clipHandler;
                string viewerGotClip = null;
                bool offer = false, connected = false, hostSwitched = false;
                using (var v = MockViewer.ConnectAsync(relayUrl, secret, partnerId).GetAwaiter().GetResult())
                {
                    string r = RunViewerHandshakeAsync(v, partnerId, pin, async cipher =>
                    {
                        RemotePacketType type; byte[] payload;
                        await v.SendAsync(cipher.EncryptPacket(RemotePacketType.AuthHello, System.Text.Encoding.UTF8.GetBytes("DirectViewer"))).ConfigureAwait(false);
                        byte[] auth = await v.ReceiveBinaryAsync(15000).ConfigureAwait(false);
                        if (auth == null || !cipher.TryDecryptPacket(auth, out type, out payload)) return;
                        await v.SendAsync(cipher.EncryptPacket(RemotePacketType.ControlCommand, new byte[] { RemoteControlCommand.EnableRegionUpdates })).ConfigureAwait(false);
                        System.Net.Sockets.TcpClient direct = null;
                        try
                        {
                            for (int i = 0; i < 400 && !hostSwitched; i++)
                            {
                                byte[] m = await v.ReceiveBinaryAsync(10000).ConfigureAwait(false);
                                if (m == null || !cipher.TryDecryptPacket(m, out type, out payload)) break;
                                uint caps;
                                if (type == RemotePacketType.HostCapabilities && PacketCodec.TryDecodeHostCapabilities(payload, out caps) && (caps & HostCapability.Direct) != 0 && !offer)
                                    await v.SendAsync(cipher.EncryptPacket(RemotePacketType.ControlCommand, new byte[] { RemoteControlCommand.RequestDirect })).ConfigureAwait(false);
                                else if (type == RemotePacketType.DirectOffer)
                                {
                                    byte[] dt; List<System.Net.IPEndPoint> cands;
                                    offer = DirectLink.TryDecodeOffer(payload, out dt, out cands);
                                    if (!offer) break;
                                    direct = await DirectLink.ConnectAsync(cands, dt, 5000, CancellationToken.None).ConfigureAwait(false);
                                    connected = direct != null;
                                    if (!connected) break;
                                    await v.SendAsync(cipher.EncryptPacket(RemotePacketType.DirectSwitch, new byte[0])).ConfigureAwait(false);
                                }
                                else if (type == RemotePacketType.DirectSwitch) hostSwitched = true;
                            }
                            if (!hostSwitched || direct == null) return;
                            var ds = direct.GetStream();
                            await DirectLink.WriteFrameAsync(ds, cipher.EncryptPacket(RemotePacketType.ClipboardText, TransferCodec.EncodeClipboardText("viewer->host direct")), CancellationToken.None).ConfigureAwait(false);
                            for (int i = 0; i < 50 && hostGotClip == null; i++) await Task.Delay(100).ConfigureAwait(false);
                            host.SendClipboardText("host->viewer direct");
                            using (var cts = new CancellationTokenSource(10000))
                            {
                                while (viewerGotClip == null)
                                {
                                    byte[] f = await DirectLink.ReadFrameAsync(ds, cts.Token).ConfigureAwait(false);
                                    if (f == null || !cipher.TryDecryptPacket(f, out type, out payload)) break;
                                    string txt;
                                    if (type == RemotePacketType.ClipboardText && TransferCodec.TryDecodeClipboardText(payload, out txt)) viewerGotClip = txt;
                                }
                            }
                        }
                        catch (Exception ex) { Console.WriteLine("  Direct link test error: " + ex.Message); }
                        finally { if (direct != null) direct.Close(); }
                    }).GetAwaiter().GetResult();
                    Assert(r == "ok" && offer, "Host offers a direct link with its addresses");
                    Assert(connected, "Viewer connects straight to the host with the session token");
                    Assert(hostSwitched, "Host switches off the relay after the viewer's switch marker");
                    Assert(hostGotClip == "viewer->host direct", "Viewer-to-host packets flow over the direct link");
                    Assert(viewerGotClip == "host->viewer direct", "Host-to-viewer packets flow over the direct link");
                }
                host.ClipboardTextReceived -= clipHandler;
                Thread.Sleep(500);
            }

            // Wrong PIN: host answers WrongPin and the relay drops the viewer
            using (var v = MockViewer.ConnectAsync(relayUrl, secret, partnerId).GetAwaiter().GetResult())
            {
                string r = RunViewerHandshakeAsync(v, partnerId, "000000", c => Task.FromResult(0)).GetAwaiter().GetResult();
                Assert(r == "error:WrongPin", "Live host rejects wrong PIN with WrongPin error (" + r + ")");
                bool closed = v.ReceiveBinaryAsync(5000).GetAwaiter().GetResult() == null && v.Texts.Exists(x => x.Contains("peer_left"));
                Assert(closed, "Relay disconnects the viewer after the host reports auth_failed");
            }

            // Outdated (0.0.7-style) viewer frames are refused without crashing the host
            using (var v = MockViewer.ConnectAsync(relayUrl, secret, partnerId).GetAwaiter().GetResult())
            {
                v.SendAsync(new byte[96]).GetAwaiter().GetResult();
                byte[] m = v.ReceiveBinaryAsync(15000).GetAwaiter().GetResult();
                HandshakeMessageType t; byte[] body; HandshakeErrorCode code; int retry;
                Assert(m != null && RemoteHandshake.TryDecode(m, out t, out body) && t == HandshakeMessageType.Error &&
                       RemoteHandshake.TryDecodeError(body, out code, out retry) && code == HandshakeErrorCode.Protocol,
                    "Host refuses frames from an outdated viewer with a Protocol error");
            }
            Assert(host.IsRunning, "Host engine keeps running after failed and refused attempts");
        }
        catch (Exception ex)
        {
            Assert(false, "Live remote-control tests threw: " + ex.Message);
        }
        finally
        {
            host.Dispose();
        }
    }

    // 18. Address book: recents and favorites
    private static void RunAddressBookTests()
    {
        // Wake-on-LAN
        byte[] wm = WakeOnLan.ParseMac("00:1a:2B-3c.4d5e");
        Assert(wm != null && WakeOnLan.FormatMac(wm) == "00-1A-2B-3C-4D-5E", "MAC addresses parse in the usual spellings");
        Assert(WakeOnLan.ParseMac("00-00-00-00-00-00") == null && WakeOnLan.ParseMac("FF-FF-FF-FF-FF-FF") == null &&
               WakeOnLan.ParseMac("01-00-5E-00-00-01") == null && WakeOnLan.ParseMac("00-1A-2B-3C-4D") == null &&
               WakeOnLan.ParseMac("00-1A-2B-3C-4D-ZZ") == null, "Broadcast, multicast and malformed MACs are refused");
        byte[] magic = WakeOnLan.BuildMagicPacket(wm);
        bool magicOk = magic.Length == 102;
        for (int i = 0; i < 6 && magicOk; i++) magicOk = magic[i] == 0xFF;
        for (int i = 6; i < 102 && magicOk; i++) magicOk = magic[i] == wm[(i - 6) % 6];
        Assert(magicOk, "Magic packet is 6 x FF + the MAC 16 times");
        var wl = WakeOnLan.DecodeList(WakeOnLan.EncodeList(new[] { "00-1A-2B-3C-4D-5E", "bogus", "00:1a:2b:3c:4d:5e", "AC-DE-48-00-11-22" }));
        Assert(wl.Count == 2 && wl[0] == "00-1A-2B-3C-4D-5E" && wl[1] == "AC-DE-48-00-11-22", "MAC list packet drops junk and duplicates");
        Assert(WakeOnLan.SubnetBroadcast(IPAddress.Parse("192.168.1.37"), IPAddress.Parse("255.255.255.0")).ToString() == "192.168.1.255" &&
               WakeOnLan.SubnetBroadcast(IPAddress.Parse("10.4.0.9"), IPAddress.Parse("255.255.0.0")).ToString() == "10.4.255.255" &&
               WakeOnLan.SubnetBroadcast(IPAddress.Parse("127.0.0.1"), IPAddress.Parse("255.0.0.0")) == null,
            "Wake-up goes to each local subnet's broadcast address");

        var list = new List<AddressBookEntry>();
        DateTime t0 = new DateTime(2026, 12, 1, 12, 0, 0, DateTimeKind.Utc);
        AddressBookStore.RecordConnection(list, "482 915 307", "OFFICE-PC", t0);
        AddressBookStore.RecordConnection(list, "111222333", "LAPTOP", t0.AddMinutes(5));
        Assert(list.Count == 2 && list[0].PartnerId == "111222333" && list[1].Name == "OFFICE-PC",
            "Address book: newest connection first, named after the remote computer");
        AddressBookStore.RecordConnection(list, "482915307", "OFFICE-PC", t0.AddMinutes(10));
        Assert(list.Count == 2 && list[0].PartnerId == "482915307", "Address book: reconnecting moves a PC to the top without duplicating it");

        AddressBookStore.Rename(list[0], "  Mum's PC\n ");
        AddressBookStore.RecordConnection(list, "482915307", "DESKTOP-XYZ", t0.AddMinutes(20));
        Assert(list[0].Name == "Mum's PC" && list[0].NameSetByUser, "Address book: a user's name is kept and cleaned of control characters");

        list[1].Favorite = true; // LAPTOP
        for (int i = 0; i < AddressBookStore.MaxRecents + 5; i++)
            AddressBookStore.RecordConnection(list, (500000000 + i).ToString(), "PC" + i, t0.AddHours(1 + i));
        Assert(list[0].PartnerId == "111222333" && list[0].Favorite, "Address book: favorites stay on top");
        Assert(list.Count == AddressBookStore.MaxRecents + 1 && AddressBookStore.Find(list, "111222333") != null &&
               AddressBookStore.Find(list, "482915307") == null,
            "Address book: only the newest recents are kept, favorites never drop off");

        string logPath = Path.Combine(Path.GetTempPath(), "onelink-log-" + Guid.NewGuid().ToString("N") + ".log");
        try
        {
            ConnectionLog.Append(logPath, new ConnectionLogEntry { Utc = t0, Direction = "out", Peer = "482 915 307", Via = "password", Event = "connected" });
            ConnectionLog.Append(logPath, new ConnectionLogEntry { Utc = t0.AddMinutes(90), Direction = "out", Peer = "482 915 307", Via = "password", Event = "ended", Seconds = 5400 });
            File.AppendAllText(logPath, "not json\n");
            ConnectionLog.Append(logPath, new ConnectionLogEntry { Utc = t0.AddMinutes(95), Direction = "in", Via = "password", Event = "wrong-credential" });
            var log = ConnectionLog.Read(logPath, 10);
            Assert(log.Count == 3 && log[0].Event == "wrong-credential" && log[1].Seconds == 5400 && log[2].Utc == t0,
                "Connection log reads newest first and skips broken lines");
            Assert(log[1].Describe() == "Session with 482 915 307 ended after 1 h 30 min" &&
                   log[0].Describe() == "Blocked a wrong unattended password" &&
                   log[2].Describe() == "Connected to 482 915 307 with the unattended password",
                "Connection log entries read as plain sentences (" + log[1].Describe() + ")");
        }
        finally { try { File.Delete(logPath); } catch { } }

        string path = Path.Combine(Path.GetTempPath(), "onelink-ab-" + Guid.NewGuid().ToString("N") + ".json");
        try
        {
            var store = new AddressBookStore(path);
            list[0].MacAddresses = new List<string> { "00-1A-2B-3C-4D-5E" };
            store.Save(list);
            var back = store.Load();
            Assert(back[0].CanWake && back[0].MacAddresses[0] == "00-1A-2B-3C-4D-5E" && !back[1].CanWake,
                "Address book keeps MAC addresses for Wake-on-LAN");
            Assert(back.Count == list.Count && back[0].PartnerId == "111222333" && back[0].Favorite &&
                   !File.ReadAllText(path).Contains("assword"),
                "Address book: saves and loads, and the file holds no passwords");
            File.WriteAllText(path, "garbage");
            Assert(store.Load().Count == 0, "Address book: a corrupt file loads as empty");
        }
        finally { try { File.Delete(path); } catch { } }
    }

    private static byte[] PrefixBytes(byte[] b, int n) { byte[] r = new byte[n]; Buffer.BlockCopy(b, 0, r, 0, n); return r; }

    private static byte[] TestUpdate(bool key, int w, int h, byte fill)
    {
        var u = new ScreenUpdate { IsKeyframe = key, SourceWidth = w, SourceHeight = h, CanvasWidth = w, CanvasHeight = h, CursorVisible = true, CursorX = 100, CursorY = 200 };
        u.Regions.Add(new ScreenRegion { X = 0, Y = 0, Width = 8, Height = 8, Jpeg = new byte[] { 0xFF, 0xD8, fill, 0xFF, 0xD9 } });
        return PacketCodec.EncodeScreenUpdate(u);
    }

    // Session recording (.onelinkrec)
    private static void RunRecordingTests()
    {
        string dir = Path.Combine(Path.GetTempPath(), "onelink-rec-" + Guid.NewGuid().ToString("N"));
        try
        {
            string p1 = SessionRecordingWriter.NewFilePath(dir, "482915307", new DateTime(2026, 12, 16, 14, 5, 33));
            Assert(Path.GetFileName(p1) == "482 915 307 2026-12-16 14.05.33.onelinkrec", "Recording file name has the Partner ID and time (" + Path.GetFileName(p1) + ")");
            byte[] k1 = TestUpdate(true, 1280, 720, 1);
            byte[] d1 = TestUpdate(false, 1280, 720, 2);
            byte[] k2 = TestUpdate(true, 1280, 720, 3);
            using (var w = new SessionRecordingWriter(p1, "482915307", "OFFICE-PC", new DateTime(2026, 12, 16, 13, 5, 33, DateTimeKind.Utc)))
            {
                Assert(!w.Write(RemotePacketType.ScreenUpdate, d1, 0) && !w.HasPicture, "Recording skips changes until the first full picture");
                Assert(!w.Write(RemotePacketType.ChatMessage, ChatCodec.Encode("hi"), 5), "Recording keeps only screen packets");
                Assert(w.Write(RemotePacketType.ScreenUpdate, k1, 100) && w.HasPicture, "Recording starts at a full picture");
                w.Write(RemotePacketType.ScreenUpdate, d1, 200);
                w.Write(RemotePacketType.ScreenUpdate, d1, 150); // clock never goes backwards
                w.Write(RemotePacketType.ScreenUpdate, k2, 30000);
                w.Write(RemotePacketType.ScreenFrame, PacketCodec.EncodeScreenFrame(800, 600, new byte[] { 0xFF, 0xD8, 0xFF, 0xD9 }), 31000);
            }
            Assert(SessionRecordingWriter.NewFilePath(dir, "482915307", new DateTime(2026, 12, 16, 14, 5, 33)).EndsWith("(2).onelinkrec", StringComparison.Ordinal),
                "A second recording in the same second gets its own name");
            using (var r = SessionRecordingReader.Open(p1))
            {
                Assert(r.PartnerId == "482915307" && r.RemoteName == "OFFICE-PC" && r.StartedUtc == new DateTime(2026, 12, 16, 13, 5, 33, DateTimeKind.Utc),
                    "Recording keeps who and when");
                Assert(r.Entries.Count == 5 && r.DurationMs == 31000 && r.Entries[2].Milliseconds == 200,
                    "Recording lists every screen packet with its time (" + r.Entries.Count + ")");
                Assert(r.Entries[0].IsKeyframe && !r.Entries[1].IsKeyframe && r.Entries[3].IsKeyframe && r.Entries[4].IsKeyframe,
                    "Recording marks full pictures");
                Assert(Convert.ToBase64String(r.ReadPayload(r.Entries[1])) == Convert.ToBase64String(d1) &&
                       Convert.ToBase64String(r.ReadPayload(r.Entries[3])) == Convert.ToBase64String(k2),
                    "Recorded packets read back byte for byte");
                Assert(r.KeyframeIndexAtOrBefore(0) == 0 && r.KeyframeIndexAtOrBefore(29999) == 0 &&
                       r.KeyframeIndexAtOrBefore(30500) == 3 && r.KeyframeIndexAtOrBefore(99999) == 4,
                    "Seeking starts from the last full picture");
            }

            // A file cut short mid-record still plays up to the last whole record
            byte[] all = File.ReadAllBytes(p1);
            string p2 = Path.Combine(dir, "cut.onelinkrec");
            File.WriteAllBytes(p2, PrefixBytes(all, all.Length - 3));
            using (var r = SessionRecordingReader.Open(p2))
                Assert(r.Entries.Count == 4 && r.DurationMs == 30000, "A recording cut short plays up to its last whole packet");

            string p3 = Path.Combine(dir, "bogus.onelinkrec");
            File.WriteAllText(p3, "not a recording at all");
            bool refused = false;
            try { SessionRecordingReader.Open(p3).Dispose(); } catch (InvalidDataException) { refused = true; }
            Assert(refused, "Files that aren't recordings are refused");

            // Annotation packet
            AnnotationOp aop; uint acol; List<ushort> apts;
            byte[] apkt = AnnotationCodec.Encode(AnnotationOp.StrokePoints, 0x0000FF00, new ushort[] { 1, 2, 65535, 4, 9 });
            Assert(AnnotationCodec.TryDecode(apkt, out aop, out acol, out apts) && aop == AnnotationOp.StrokePoints && acol == 0xFF00FF00 &&
                   apts.Count == 4 && apts[2] == 65535, "Drawing packet round-trips (odd trailing value dropped, colour opaque)");
            Assert(!AnnotationCodec.TryDecode(new byte[] { 9, 0, 0, 0, 0 }, out aop, out acol, out apts) &&
                   !AnnotationCodec.TryDecode(new byte[] { 1, 0, 0, 0, 0, 1 }, out aop, out acol, out apts), "Malformed drawing packets are refused");
            int apx, apy;
            AnnotationCodec.ToPixels(65535, 0, new MonitorDescriptor { Left = 2560, Top = 0, Width = 1920, Height = 1080 }, out apx, out apy);
            Assert(apx == 2560 + 1919 && apy == 0, "Drawing lands on the monitor the viewer is looking at");
            var aw = AnnotationEvent.FromWire(new AnnotationEvent { Op = AnnotationOp.StrokeStart, Color = 0xFFEF4444, Points = new List<int> { -1920, 5, 10, 20 } }.ToWire());
            Assert(aw != null && aw.Op == AnnotationOp.StrokeStart && aw.Color == 0xFFEF4444 && aw.Points.Count == 4 && aw.Points[0] == -1920 &&
                   AnnotationEvent.FromWire("4;0;") == null && AnnotationEvent.FromWire("1;0;1,2,3") == null, "Drawing crosses the helper pipe intact");

            // System info packet
            var si = SystemInfo.Decode(SystemInfo.Encode(new List<KeyValuePair<string, string>>
            {
                new KeyValuePair<string, string>("Windows", "Windows 11 Pro 24H2"),
                new KeyValuePair<string, string>("Bad\tlabel", "line\nbreak"),
                new KeyValuePair<string, string>("", "no label")
            }));
            Assert(si.Count == 2 && si[0].Key == "Windows" && si[0].Value == "Windows 11 Pro 24H2" && si[1].Key == "Badlabel" && si[1].Value == "linebreak",
                "System info packet round-trips and strips control characters");
            Assert(SystemInfo.FormatBytes(512) == "512 B" && SystemInfo.FormatBytes(1536) == "1.5 KB" && SystemInfo.FormatBytes(16.0 * 1024 * 1024 * 1024) == "16.0 GB" &&
                   SystemInfo.FormatUptime(TimeSpan.FromMinutes(75)) == "1 h 15 min" && SystemInfo.FormatUptime(TimeSpan.FromHours(50)) == "2 d 2 h",
                "System info sizes and uptime read naturally");
            var collected = SystemInfo.Collect();
            Assert(collected.Exists(kv => kv.Key == "Computer name") && SystemInfo.Encode(collected).Length <= SystemInfo.MaxPayloadBytes,
                "System info collects without throwing and fits one packet");
        }
        catch (Exception ex)
        {
            Assert(false, "Recording tests threw: " + ex.Message);
        }
        finally { try { Directory.Delete(dir, true); } catch { } }
    }

    // 17. Unattended access: permanent password next to the session PIN
    private static bool RunUnattendedHandshake(string partnerId, System.Numerics.BigInteger hostScalar, CredentialKind hostKind, string viewerCredential)
    {
        var viewer = RemoteHandshake.ForViewer(partnerId, viewerCredential);
        var host = RemoteHandshake.ForHost(partnerId, hostScalar, hostKind);
        HandshakeMessageType t;
        byte[] body, hostShare, viewerConfirm, hostConfirm;
        E2ESessionCipher hc, vc;
        if (!RemoteHandshake.TryDecode(viewer.CreateViewerShare(), out t, out body)) return false;
        if (!host.TryHandleViewerShare(body, out hostShare)) return false;
        RemoteHandshake.TryDecode(hostShare, out t, out body);
        if (!viewer.TryHandleHostShare(body, out viewerConfirm)) return false;
        RemoteHandshake.TryDecode(viewerConfirm, out t, out body);
        if (!host.TryHandleViewerConfirm(body, out hostConfirm, out hc)) return false;
        RemoteHandshake.TryDecode(hostConfirm, out t, out body);
        return viewer.TryHandleHostConfirm(body, out vc);
    }

    private static void RunUnattendedTests()
    {
        Assert(RemoteProtocol.ClassifyCredential("739412") == CredentialKind.SessionPin &&
               RemoteProtocol.ClassifyCredential(" 739 412 ") == CredentialKind.SessionPin &&
               RemoteProtocol.ClassifyCredential("739-412") == CredentialKind.SessionPin,
            "Digits (with spaces or dashes) are read as a session PIN");
        Assert(RemoteProtocol.ClassifyCredential("Garden#2026") == CredentialKind.UnattendedPassword &&
               RemoteProtocol.ClassifyCredential("12345678a") == CredentialKind.UnattendedPassword,
            "Anything with a letter or symbol is read as the unattended password");
        string chatOut;
        Assert(ChatCodec.TryDecode(ChatCodec.Encode("  hello\u0007\nworld  "), out chatOut) && chatOut == "hello\nworld",
            "Chat text is trimmed and loses control characters but keeps line breaks");
        Assert(ChatCodec.Clean(new string('x', 5000)).Length == ChatCodec.MaxChars, "Chat messages are capped at 2000 characters");
        Assert(!ChatCodec.TryDecode(new byte[] { 0xC3, 0x28 }, out chatOut) && !ChatCodec.TryDecode(new byte[0], out chatOut),
            "Invalid UTF-8 and empty chat payloads are dropped");
        Assert(RemoteProtocol.ValidateUnattendedPassword("Garden#2026") == null, "A good unattended password is accepted");
        Assert(RemoteProtocol.ValidateUnattendedPassword("Ab1!") != null, "Unattended password shorter than 8 characters is refused");
        Assert(RemoteProtocol.ValidateUnattendedPassword("1234567890") != null, "Digits-only unattended password is refused (would look like a PIN)");
        Assert(RemoteProtocol.ValidateUnattendedPassword("aaaaaaaa1") != null, "Unattended password with too few different characters is refused");
        Assert(RemoteProtocol.ValidateUnattendedPassword(" Garden#2026") != null, "Unattended password with a leading space is refused");

        string id = "482915307";
        var pwScalar = RemoteHandshake.DeriveUnattendedScalar(id, "Garden#2026");
        var pinScalar = RemoteHandshake.DerivePinScalar(id, "739412");
        Assert(pwScalar != RemoteHandshake.DerivePinScalar(id, "Garden#2026"),
            "Unattended password scalar is domain-separated from a PIN scalar");
        Assert(RunUnattendedHandshake(id, pwScalar, CredentialKind.UnattendedPassword, "Garden#2026"),
            "SPAKE2 handshake succeeds with the right unattended password");
        Assert(!RunUnattendedHandshake(id, pwScalar, CredentialKind.UnattendedPassword, "Garden#2027"),
            "SPAKE2 handshake fails with a wrong unattended password");
        Assert(!RunUnattendedHandshake(id, pinScalar, CredentialKind.SessionPin, "Garden#2026"),
            "The unattended password does not open a PIN session");

        HandshakeMessageType t; byte[] body;
        Assert(RemoteHandshake.TryDecode(RemoteHandshake.ForViewer(id, "Garden#2026").CreateViewerShare(), out t, out body) &&
               t == HandshakeMessageType.ViewerSharePassword,
            "Viewer marks a password handshake as ViewerSharePassword");

        var cfg = UnattendedConfig.Create("482 915 307", "wss://relay.example.com", "s3cret", "Garden#2026");
        var back = UnattendedConfig.FromJson(cfg.ToJson());
        Assert(back != null && back.PartnerId == id && back.Scalar == pwScalar && back.RelaySecret == "s3cret" &&
               back.RelayUrl == cfg.RelayUrl && !cfg.ToJson().Contains("Garden"),
            "Unattended config round-trips and never contains the password itself");
        Assert(UnattendedConfig.FromJson("{\"partnerId\":\"123\",\"relayUrl\":\"wss://x\",\"scalar\":\"ab\"}") == null &&
               UnattendedConfig.FromJson("not json") == null,
            "Malformed unattended configs are ignored");
        bool threw = false;
        try { UnattendedConfig.Create(id, "wss://relay.example.com", "", "short"); } catch (ArgumentException) { threw = true; }
        Assert(threw, "Unattended config refuses a weak password");

        // RFC 6238 appendix B (SHA-1 secret "12345678901234567890"), last 6 digits
        byte[] rfc = Encoding.ASCII.GetBytes("12345678901234567890");
        Assert(Totp.Code(rfc, 59 / 30) == "287082" && Totp.Code(rfc, 1111111109 / 30) == "081804" &&
               Totp.Code(rfc, 1234567890 / 30) == "005924" && Totp.Code(rfc, 20000000000L / 30) == "353130",
            "TOTP codes match the RFC 6238 test vectors");
        DateTime t0 = new DateTime(2026, 12, 16, 12, 0, 10, DateTimeKind.Utc);
        long st = Totp.StepFor(t0);
        Assert(Totp.Verify(rfc, Totp.Code(rfc, st), t0) == st && Totp.Verify(rfc, Totp.Code(rfc, st - 1), t0) == st - 1 &&
               Totp.Verify(rfc, Totp.Code(rfc, st + 1), t0) == st + 1 && Totp.Verify(rfc, Totp.Code(rfc, st + 3), t0) == -1 &&
               Totp.Verify(rfc, "12345", t0) == -1 && Totp.Verify(null, "123456", t0) == -1,
            "TOTP accepts one step of clock drift and nothing more");
        Assert(Totp.Normalize("123 456") == "123456" && Totp.Normalize("123-456") == "123456" &&
               Totp.Normalize("12345") == null && Totp.Normalize("1234a56") == null && Totp.Normalize(null) == null,
            "Typed authenticator codes are normalised");
        byte[] sec = Totp.NewSecret();
        string b32 = Totp.ToBase32(sec);
        byte[] secBack = Totp.FromBase32(Totp.Grouped(sec).ToLowerInvariant());
        Assert(sec.Length == 20 && b32.Length == 32 && secBack != null && Convert.ToBase64String(secBack) == Convert.ToBase64String(sec),
            "TOTP secret round-trips through base32 (grouped, lower case)");
        Assert(Totp.ToBase32(Encoding.ASCII.GetBytes("foobar")) == "MZXW6YTBOI", "Base32 matches RFC 4648");
        string uri = Totp.OtpAuthUri(sec, id);
        Assert(uri.StartsWith("otpauth://totp/", StringComparison.Ordinal) && uri.Contains("secret=" + b32), "otpauth link carries the secret");

        cfg.TotpSecret = sec;
        back = UnattendedConfig.FromJson(cfg.ToJson());
        Assert(back != null && back.TotpSecret != null && Convert.ToBase64String(back.TotpSecret) == Convert.ToBase64String(sec),
            "Unattended config keeps the authenticator secret");
        Assert(UnattendedConfig.FromJson(cfg.ToJson().Replace(b32, "!!!")) == null, "A corrupt authenticator secret fails closed");
    }

    /// <summary>Handshake + AuthHello. Returns "accepted", "declined", "error:Code" or a failure tag.</summary>
    private static string RunViewerLogin(string relayUrl, string secret, string partnerId, string credential, Action<MockViewer, E2ESessionCipher> whileConnected)
    {
        using (var v = MockViewer.ConnectAsync(relayUrl, secret, partnerId).GetAwaiter().GetResult())
        {
            string auth = null;
            string r = RunViewerHandshakeAsync(v, partnerId, credential, async cipher =>
            {
                await v.SendAsync(cipher.EncryptPacket(RemotePacketType.AuthHello, Encoding.UTF8.GetBytes("TestViewer"))).ConfigureAwait(false);
                // Decrypt every packet in order (the cipher checks sequence numbers) until AuthResult.
                for (int i = 0; i < 50 && auth == null; i++)
                {
                    byte[] reply = await v.ReceiveBinaryAsync(15000).ConfigureAwait(false);
                    if (reply == null) break;
                    RemotePacketType type; byte[] payload;
                    if (cipher.TryDecryptPacket(reply, out type, out payload) && type == RemotePacketType.AuthResult)
                        auth = payload.Length > 0 && payload[0] == 1 ? "accepted" : "declined";
                }
                if (auth == "accepted" && whileConnected != null) whileConnected(v, cipher);
            }).GetAwaiter().GetResult();
            return r == "ok" ? (auth ?? "no-auth-result") : r;
        }
    }

    /// <summary>
    /// Login that answers a TotpRequired with <paramref name="code"/>. Returns "accepted", "declined",
    /// "accepted-without-totp" (when code != null), "totp-asked-without-code" or a failure tag.
    /// </summary>
    private static string RunViewerLoginTotp(string relayUrl, string secret, string partnerId, string credential, string code)
    {
        using (var v = MockViewer.ConnectAsync(relayUrl, secret, partnerId).GetAwaiter().GetResult())
        {
            string auth = null;
            bool asked = false;
            string r = RunViewerHandshakeAsync(v, partnerId, credential, async cipher =>
            {
                await v.SendAsync(cipher.EncryptPacket(RemotePacketType.AuthHello, Encoding.UTF8.GetBytes("TestViewer"))).ConfigureAwait(false);
                for (int i = 0; i < 50 && auth == null; i++)
                {
                    byte[] reply = await v.ReceiveBinaryAsync(15000).ConfigureAwait(false);
                    if (reply == null) break;
                    RemotePacketType type; byte[] payload;
                    if (!cipher.TryDecryptPacket(reply, out type, out payload)) continue;
                    if (type == RemotePacketType.TotpRequired)
                    {
                        asked = true;
                        if (code == null) { auth = "totp-asked-without-code"; break; }
                        await v.SendAsync(cipher.EncryptPacket(RemotePacketType.TotpCode, Encoding.ASCII.GetBytes(code))).ConfigureAwait(false);
                    }
                    else if (type == RemotePacketType.AuthResult)
                        auth = payload.Length > 0 && payload[0] == 1 ? "accepted" : "declined";
                }
            }).GetAwaiter().GetResult();
            if (r != "ok") return r;
            if (auth == "accepted" && code != null && !asked) return "accepted-without-totp";
            return auth ?? "no-auth-result";
        }
    }

    private static void RunLiveUnattendedTests(string relayUrl, string secret)
    {
        string partnerId = RemoteProtocol.GeneratePartnerId();
        var scalar = RemoteHandshake.DeriveUnattendedScalar(partnerId, "Garden#2026");
        var host = new ScreenHostEngine(relayUrl, partnerId, null, secret, null, Path.Combine(Path.GetTempPath(), "OneLink Test Received"), null, scalar);
        if (Environment.OSVersion.Platform != PlatformID.Win32NT) host.StreamScreen = false; // no desktop to capture
        host.AllowUpnp = false;
        try
        {
            host.StartAsync().GetAwaiter().GetResult();
            Assert(host.HasUnattendedPassword && !host.HasSessionPin, "Unattended host starts without a PIN");

            bool wasUnattended = false;
            string r = RunViewerLogin(relayUrl, secret, partnerId, "Garden#2026", (v, c) =>
            {
                for (int i = 0; i < 50 && !host.IsViewerConnected; i++) Thread.Sleep(20);
                wasUnattended = host.IsViewerUnattended;
            });
            Assert(r == "accepted", "Viewer gets in with the unattended password, no consent prompt (" + r + ")");
            Assert(wasUnattended, "Host reports the session as unattended");

            r = RunViewerLogin(relayUrl, secret, partnerId, "Garden#2027", null);
            Assert(r == "error:WrongPin", "Wrong unattended password is rejected (" + r + ")");

            r = RunViewerLogin(relayUrl, secret, partnerId, "739412", null);
            Assert(r == "error:CredentialNotAvailable", "A PIN is refused while no PIN is set (" + r + ")");

            // The OneLink window adds its PIN to the same host (the relay allows one host per room).
            int consentAsked = 0;
            host.SetSessionPin("739412", name => { Interlocked.Increment(ref consentAsked); return Task.FromResult(true); });
            r = RunViewerLogin(relayUrl, secret, partnerId, "739412", null);
            Assert(r == "accepted" && consentAsked == 1, "PIN works next to the password and still asks for consent (" + r + ")");
            r = RunViewerLogin(relayUrl, secret, partnerId, "Garden#2026", null);
            Assert(r == "accepted" && consentAsked == 1, "Password still works while a PIN is set, without consent (" + r + ")");

            // Stop Sharing in the window removes the PIN and ends a PIN session, but not unattended access.
            bool pinSessionEnded = false;
            r = RunViewerLogin(relayUrl, secret, partnerId, "739412", (v, c) =>
            {
                for (int i = 0; i < 50 && !host.IsViewerConnected; i++) Thread.Sleep(20);
                host.ClearSessionPin();
                for (int i = 0; i < 200; i++)
                {
                    byte[] m = v.ReceiveBinaryAsync(5000).GetAwaiter().GetResult();
                    if (m == null) break;
                    RemotePacketType type; byte[] payload;
                    if (c.TryDecryptPacket(m, out type, out payload) && type == RemotePacketType.Disconnect) { pinSessionEnded = true; break; }
                }
            });
            Assert(pinSessionEnded, "Removing the PIN disconnects the viewer who used it");
            r = RunViewerLogin(relayUrl, secret, partnerId, "739412", null);
            Assert(r == "error:CredentialNotAvailable", "Removed PIN no longer works (" + r + ")");

            bool unattendedSurvived = false;
            host.SetSessionPin("739412", name => Task.FromResult(true));
            r = RunViewerLogin(relayUrl, secret, partnerId, "Garden#2026", (v, c) =>
            {
                for (int i = 0; i < 50 && !host.IsViewerConnected; i++) Thread.Sleep(20);
                host.ClearSessionPin();
                Thread.Sleep(500);
                unattendedSurvived = host.IsViewerConnected;
            });
            Assert(unattendedSurvived, "Removing the PIN keeps an unattended session connected");

            // Chat both ways during a session
            string hostGot = null;
            Action<string> onChat = t => hostGot = t;
            host.ChatReceived += onChat;
            string viewerGot = null;
            r = RunViewerLogin(relayUrl, secret, partnerId, "Garden#2026", (v, c) =>
            {
                for (int i = 0; i < 50 && !host.IsViewerConnected; i++) Thread.Sleep(20);
                v.SendAsync(c.EncryptPacket(RemotePacketType.ChatMessage, ChatCodec.Encode("Hei! Kan du se skjermen?"))).GetAwaiter().GetResult();
                for (int i = 0; i < 100 && hostGot == null; i++) Thread.Sleep(20);
                host.SendChat("Ja, takk \u2764");
                for (int i = 0; i < 200 && viewerGot == null; i++)
                {
                    byte[] m = v.ReceiveBinaryAsync(5000).GetAwaiter().GetResult();
                    if (m == null) break;
                    RemotePacketType type; byte[] payload; string text;
                    if (c.TryDecryptPacket(m, out type, out payload) && type == RemotePacketType.ChatMessage && ChatCodec.TryDecode(payload, out text))
                        viewerGot = text;
                }
            });
            host.ChatReceived -= onChat;

            // Restart: only unattended-password sessions may restart the PC (they can reconnect afterwards)
            int restarts = 0;
            host.RestartHandler = () => { Interlocked.Increment(ref restarts); return true; };
            Func<string, byte, string> askRestartCmd = (cred, cmd) =>
            {
                string notice = null;
                RunViewerLogin(relayUrl, secret, partnerId, cred, (v, c) =>
                {
                    v.SendAsync(c.EncryptPacket(RemotePacketType.ControlCommand, new byte[] { cmd })).GetAwaiter().GetResult();
                    for (int i = 0; i < 200 && notice == null; i++)
                    {
                        byte[] m = v.ReceiveBinaryAsync(5000).GetAwaiter().GetResult();
                        if (m == null) break;
                        RemotePacketType type; byte[] payload;
                        if (c.TryDecryptPacket(m, out type, out payload) && type == RemotePacketType.HostNotice)
                            notice = Encoding.UTF8.GetString(payload);
                    }
                });
                return notice ?? "none";
            };
            Func<string, string> askRestart = cred => askRestartCmd(cred, RemoteControlCommand.RestartHost);
            host.SetSessionPin("739412", name => Task.FromResult(true));
            string pinNotice = askRestart("739412");
            Assert(restarts == 0 && pinNotice.Contains("unattended access password"), "A PIN session can't restart the PC (" + pinNotice + ")");
            string pwNotice = askRestart("Garden#2026");
            Assert(restarts == 1 && pwNotice.StartsWith("Restarting"), "An unattended session restarts the PC and is told so (" + pwNotice + ")");
            // Safe Mode restart: same rule; a failure reason from Windows reaches the viewer
            int safeRestarts = 0;
            string safeError = null;
            host.SafeModeRestartHandler = () => { Interlocked.Increment(ref safeRestarts); return safeError; };
            string safePin = askRestartCmd("739412", RemoteControlCommand.RestartHostSafeMode);
            Assert(safeRestarts == 0 && safePin.Contains("unattended access password"), "A PIN session can't restart the PC in Safe Mode (" + safePin + ")");
            string safePw = askRestartCmd("Garden#2026", RemoteControlCommand.RestartHostSafeMode);
            Assert(safeRestarts == 1 && restarts == 1 && safePw.StartsWith("Restarting in Safe Mode"), "An unattended session restarts the PC in Safe Mode and is told so (" + safePw + ")");
            safeError = "Windows refused to turn on Safe Mode (bcdedit exit code 1).";
            string safeFail = askRestartCmd("Garden#2026", RemoteControlCommand.RestartHostSafeMode);
            Assert(safeFail == safeError, "The viewer hears why a Safe Mode restart failed (" + safeFail + ")");
            host.ClearSessionPin();
            Assert(hostGot == "Hei! Kan du se skjermen?", "Host receives the viewer's chat message (" + (hostGot ?? "null") + ")");
            Assert(viewerGot == "Ja, takk \u2764", "Viewer receives the host's chat reply (" + (viewerGot ?? "null") + ")");
            // Pause control: the person at the PC stops the viewer's input; the viewer is told
            string pauseNotice = null;
            bool pausedInEngine = false;
            RunViewerLogin(relayUrl, secret, partnerId, "Garden#2026", (v, c) =>
            {
                for (int i = 0; i < 50 && !host.IsViewerConnected; i++) Thread.Sleep(20);
                host.SetInputPaused(true);
                pausedInEngine = host.InputPaused;
                for (int i = 0; i < 200 && pauseNotice == null; i++)
                {
                    byte[] m = v.ReceiveBinaryAsync(5000).GetAwaiter().GetResult();
                    if (m == null) break;
                    RemotePacketType type; byte[] payload;
                    if (c.TryDecryptPacket(m, out type, out payload) && type == RemotePacketType.HostNotice)
                        pauseNotice = Encoding.UTF8.GetString(payload);
                }
            });
            Assert(pausedInEngine && pauseNotice != null && pauseNotice.Contains("paused"), "Pausing control tells the viewer (" + (pauseNotice ?? "null") + ")");
            bool resetOnNewSession = true;
            RunViewerLogin(relayUrl, secret, partnerId, "Garden#2026", (v, c) =>
            {
                for (int i = 0; i < 50 && !host.IsViewerConnected; i++) Thread.Sleep(20);
                resetOnNewSession = !host.InputPaused;
            });
            Assert(resetOnNewSession, "A new session starts with control (pause doesn't carry over)");

            // Privacy mode requests reach the window only for unattended sessions
            bool? privacyAsked = null;
            Action<bool> onPrivacy = on => privacyAsked = on;
            host.PrivacyModeRequested += onPrivacy;
            host.SetSessionPin("739412", name => Task.FromResult(true));
            Func<string, string> askPrivacy = cred =>
            {
                string notice = null;
                RunViewerLogin(relayUrl, secret, partnerId, cred, (v, c) =>
                {
                    v.SendAsync(c.EncryptPacket(RemotePacketType.ControlCommand, new byte[] { RemoteControlCommand.PrivacyOn })).GetAwaiter().GetResult();
                    for (int i = 0; i < 100 && notice == null && privacyAsked == null; i++)
                    {
                        byte[] m = v.ReceiveBinaryAsync(300).GetAwaiter().GetResult();
                        RemotePacketType type; byte[] payload;
                        if (m != null && c.TryDecryptPacket(m, out type, out payload) && type == RemotePacketType.HostNotice)
                            notice = Encoding.UTF8.GetString(payload);
                    }
                });
                return notice;
            };
            string privacyNotice = askPrivacy("739412");
            Assert(privacyAsked == null && privacyNotice != null && privacyNotice.Contains("unattended"),
                "A PIN session can't turn on privacy mode (" + (privacyNotice ?? "null") + ")");
            askPrivacy("Garden#2026");
            Assert(privacyAsked == true, "An unattended session's privacy request reaches the OneLink window");
            host.PrivacyModeRequested -= onPrivacy;

            // The person at the host is told when the viewer records
            var recEvents = new List<bool>();
            Action<bool> onRec = on => { lock (recEvents) recEvents.Add(on); };
            host.ViewerRecordingChanged += onRec;
            RunViewerLogin(relayUrl, secret, partnerId, "739412", (v, c) =>
            {
                v.SendAsync(c.EncryptPacket(RemotePacketType.ControlCommand, new byte[] { RemoteControlCommand.RecordingStarted })).GetAwaiter().GetResult();
                v.SendAsync(c.EncryptPacket(RemotePacketType.ControlCommand, new byte[] { RemoteControlCommand.RecordingStopped })).GetAwaiter().GetResult();
                for (int i = 0; i < 100; i++) { lock (recEvents) if (recEvents.Count >= 2) break; Thread.Sleep(20); }
            });
            host.ViewerRecordingChanged -= onRec;

            // Drawing on the host's screen
            var drawn = new List<AnnotationEvent>();
            Action<AnnotationEvent> onDraw = ev => { lock (drawn) drawn.Add(ev); };
            host.AnnotationReceived += onDraw;
            RunViewerLogin(relayUrl, secret, partnerId, "739412", (v, c) =>
            {
                v.SendAsync(c.EncryptPacket(RemotePacketType.Annotation, AnnotationCodec.Encode(AnnotationOp.StrokeStart, AnnotationCodec.DefaultColor, new ushort[] { 0, 0 }))).GetAwaiter().GetResult();
                v.SendAsync(c.EncryptPacket(RemotePacketType.Annotation, AnnotationCodec.Encode(AnnotationOp.StrokePoints, 0, new ushort[] { 65535, 65535, 32768, 32768 }))).GetAwaiter().GetResult();
                v.SendAsync(c.EncryptPacket(RemotePacketType.Annotation, AnnotationCodec.Encode(AnnotationOp.Clear, 0, null))).GetAwaiter().GetResult();
                for (int i = 0; i < 100; i++) { lock (drawn) if (drawn.Count >= 3) break; Thread.Sleep(20); }
            });
            host.AnnotationReceived -= onDraw;
            // Needs real monitors to map onto, so this one only runs on Windows.
            if (Environment.OSVersion.Platform == PlatformID.Win32NT)
            lock (drawn)
                Assert(drawn.Count == 3 && drawn[0].Op == AnnotationOp.StrokeStart && drawn[0].Points.Count == 2 &&
                       drawn[1].Points.Count == 4 && drawn[1].Points[0] > drawn[0].Points[0] && drawn[2].Op == AnnotationOp.Clear,
                    "Viewer's drawing reaches the host in screen pixels (" + drawn.Count + " events)");

            // Remote command prompt: unattended sessions only, closed by pause and by disconnect
            Func<string, bool, string> runShell = (cred, pauseMidway) =>
            {
                var got = new StringBuilder();
                string closedWhy = null;
                RunViewerLogin(relayUrl, secret, partnerId, cred, (v, c) =>
                {
                    v.SendAsync(c.EncryptPacket(RemotePacketType.ControlCommand, new byte[] { RemoteControlCommand.ShellOpen })).GetAwaiter().GetResult();
                    Thread.Sleep(300);
                    v.SendAsync(c.EncryptPacket(RemotePacketType.ShellInput, Encoding.UTF8.GetBytes("echo onelink-shell-ok"))).GetAwaiter().GetResult();
                    DateTime until = DateTime.UtcNow.AddSeconds(15);
                    bool paused = false;
                    while (DateTime.UtcNow < until && closedWhy == null)
                    {
                        byte[] m = v.ReceiveBinaryAsync(1000).GetAwaiter().GetResult();
                        RemotePacketType type; byte[] payload;
                        if (m != null && c.TryDecryptPacket(m, out type, out payload))
                        {
                            if (type == RemotePacketType.ShellOutput) got.Append(Encoding.UTF8.GetString(payload));
                            else if (type == RemotePacketType.ShellClosed) closedWhy = Encoding.UTF8.GetString(payload);
                        }
                        if (got.ToString().Contains("onelink-shell-ok") && !got.ToString().Contains("echo onelink"))
                        {
                            if (!pauseMidway) break;
                        }
                        if (pauseMidway && !paused && got.ToString().IndexOf("onelink-shell-", StringComparison.Ordinal) >= 0)
                        {
                            paused = true;
                            host.SetInputPaused(true);
                        }
                        if (!pauseMidway && got.ToString().Split(new[] { "onelink-shell-ok" }, StringSplitOptions.None).Length > 2) break;
                    }
                });
                host.SetInputPaused(false);
                return closedWhy != null ? "closed:" + closedWhy : got.ToString();
            };
            string shellOut = runShell("Garden#2026", false);
            Assert(shellOut.Contains("onelink-shell-ok"), "Unattended session runs commands in the remote command prompt (" + (shellOut.Length > 120 ? shellOut.Substring(0, 120) : shellOut).Replace("\r", " ").Replace("\n", " ") + ")");
            for (int i = 0; i < 100 && host.IsShellOpen; i++) Thread.Sleep(20);
            Assert(!host.IsShellOpen, "The command prompt ends with the session");
            string pinShell = runShell("739412", false);
            Assert(pinShell.StartsWith("closed:", StringComparison.Ordinal) && pinShell.Contains("unattended"), "A PIN session can't open a command prompt (" + pinShell + ")");
            string pausedShell = runShell("Garden#2026", true);
            Assert(pausedShell.StartsWith("closed:", StringComparison.Ordinal) && pausedShell.Contains("paused"), "Pausing control closes the command prompt (" + (pausedShell.Length > 100 ? pausedShell.Substring(0, 100) : pausedShell) + ")");

            // System info on request
            List<KeyValuePair<string, string>> sysInfo = null;
            RunViewerLogin(relayUrl, secret, partnerId, "739412", (v, c) =>
            {
                v.SendAsync(c.EncryptPacket(RemotePacketType.ControlCommand, new byte[] { RemoteControlCommand.RequestSystemInfo })).GetAwaiter().GetResult();
                for (int i = 0; i < 200 && sysInfo == null; i++)
                {
                    byte[] m = v.ReceiveBinaryAsync(5000).GetAwaiter().GetResult();
                    if (m == null) break;
                    RemotePacketType type; byte[] payload;
                    if (c.TryDecryptPacket(m, out type, out payload) && type == RemotePacketType.SystemInfo) sysInfo = SystemInfo.Decode(payload);
                }
            });
            Assert(sysInfo != null && sysInfo.Exists(kv => kv.Key == "Computer name" && kv.Value == Environment.MachineName) &&
                   sysInfo.Exists(kv => kv.Key == "OneLink version"), "Viewer gets the partner PC's system info on request");

            // Per-session permissions: the host can turn off clipboard and file transfer
            string clipGot = null;
            Action<string> onClip = t => clipGot = t;
            host.ClipboardTextReceived += onClip;
            string fileRefusal = null;
            bool sawNotice = false;
            r = RunViewerLogin(relayUrl, secret, partnerId, "739412", (v, c) =>
            {
                for (int i = 0; i < 50 && !host.IsViewerConnected; i++) Thread.Sleep(20);
                host.SetTransferPermissions(false, false);
                v.SendAsync(c.EncryptPacket(RemotePacketType.ClipboardText, TransferCodec.EncodeClipboardText("secret clipboard"))).GetAwaiter().GetResult();
                v.SendAsync(c.EncryptPacket(RemotePacketType.FileOffer, TransferCodec.EncodeFileOffer(7, 10, "a.txt"))).GetAwaiter().GetResult();
                for (int i = 0; i < 200 && fileRefusal == null; i++)
                {
                    byte[] m = v.ReceiveBinaryAsync(5000).GetAwaiter().GetResult();
                    if (m == null) break;
                    RemotePacketType type; byte[] payload;
                    if (!c.TryDecryptPacket(m, out type, out payload)) continue;
                    if (type == RemotePacketType.HostNotice && Encoding.UTF8.GetString(payload).Contains("turned off clipboard")) sawNotice = true;
                    uint id; byte dir; string reason;
                    if (type == RemotePacketType.FileCancel && TransferCodec.TryDecodeFileCancel(payload, out id, out dir, out reason) && id == 7) fileRefusal = reason;
                }
                Thread.Sleep(200);
            });
            host.ClipboardTextReceived -= onClip;
            Assert(r == "accepted" && fileRefusal != null && fileRefusal.Contains("turned off file transfer"), "Blocked file transfer refuses the viewer's file (" + (fileRefusal ?? "null") + ")");
            Assert(clipGot == null, "Blocked clipboard ignores the viewer's clipboard");
            Assert(sawNotice, "Viewer is told what the host turned off");
            Assert(RunViewerLogin(relayUrl, secret, partnerId, "739412", (v, c) =>
            {
                for (int i = 0; i < 50 && !host.IsViewerConnected; i++) Thread.Sleep(20);
            }) == "accepted" && host.ClipboardAllowed && host.FilesAllowed, "Every new session starts with clipboard and files allowed");
            lock (recEvents)
                Assert(recEvents.Count == 2 && recEvents[0] && !recEvents[1], "Host hears when the viewer starts and stops recording");

            // Optional authenticator code (TOTP) after the unattended password
            byte[] totp = Totp.NewSecret();
            host.UnattendedTotpSecret = totp;
            long nowStep = Totp.StepFor(DateTime.UtcNow);
            string good = Totp.Code(totp, nowStep);
            string bad = "000000";
            while (bad == good || bad == Totp.Code(totp, nowStep - 1) || bad == Totp.Code(totp, nowStep + 1) || bad == Totp.Code(totp, nowStep + 2))
                bad = ((int.Parse(bad) + 137) % 1000000).ToString("D6");
            r = RunViewerLoginTotp(relayUrl, secret, partnerId, "Garden#2026", bad);
            Assert(r == "declined", "A wrong authenticator code is rejected (" + r + ")");
            r = RunViewerLoginTotp(relayUrl, secret, partnerId, "Garden#2026", good);
            Assert(r == "accepted", "Password + right authenticator code gets in (" + r + ")");
            r = RunViewerLoginTotp(relayUrl, secret, partnerId, "Garden#2026", good);
            Assert(r == "declined", "An authenticator code can't be used twice (" + r + ")");
            r = RunViewerLoginTotp(relayUrl, secret, partnerId, "Garden#2026", Totp.Code(totp, Totp.StepFor(DateTime.UtcNow) + 1));
            Assert(r == "accepted", "The next code still works (" + r + ")");
            host.SetSessionPin("739412", name => Task.FromResult(true));
            r = RunViewerLoginTotp(relayUrl, secret, partnerId, "739412", null);
            Assert(r == "accepted", "PIN sessions are not asked for an authenticator code (" + r + ")");
            host.UnattendedTotpSecret = null;

            host.ClearSessionPin();
            Assert(host.IsRunning, "Unattended host keeps running");
        }
        catch (Exception ex)
        {
            Assert(false, "Live unattended tests threw: " + ex.Message);
        }
        finally
        {
            host.Dispose();
        }
    }

    private static async Task<ClientWebSocket> ConnectRelayAsync(string relayUrl, string role, string room, string secret, string expectText)
    {
        string err;
        string norm = RelayHelper.NormalizeAndValidateRelayUrl(relayUrl, out err);
        if (err != null) throw new ArgumentException(err);
        var ws = new ClientWebSocket();
        if (!string.IsNullOrEmpty(secret)) ws.Options.SetRequestHeader("X-Relay-Secret", secret);
        using (var cts = new CancellationTokenSource(10000))
        {
            await ws.ConnectAsync(RelayHelper.BuildWsEndpoint(norm, role, room), cts.Token).ConfigureAwait(false);
            if (expectText != null)
            {
                string txt = await ReceiveTextAsync(ws, cts.Token).ConfigureAwait(false);
                if (txt == null || !txt.Contains(expectText))
                {
                    ws.Dispose();
                    throw new IOException("Expected '" + expectText + "' from relay, got: " + txt);
                }
            }
        }
        return ws;
    }

    private static async Task<string> ReceiveTextAsync(ClientWebSocket ws, CancellationToken token)
    {
        byte[] buf = new byte[4096];
        WebSocketReceiveResult res = await ws.ReceiveAsync(new ArraySegment<byte>(buf), token).ConfigureAwait(false);
        if (res.MessageType != WebSocketMessageType.Text) return null;
        return Encoding.UTF8.GetString(buf, 0, res.Count);
    }

    private static async Task<byte[]> ReceiveBinaryAsync(ClientWebSocket ws, CancellationToken token)
    {
        byte[] buf = new byte[65536];
        using (var ms = new MemoryStream())
        {
            while (true)
            {
                WebSocketReceiveResult res = await ws.ReceiveAsync(new ArraySegment<byte>(buf), token).ConfigureAwait(false);
                if (res.MessageType == WebSocketMessageType.Close) return null;
                if (res.MessageType == WebSocketMessageType.Text) continue; // skip relay control messages
                ms.Write(buf, 0, res.Count);
                if (res.EndOfMessage) return ms.ToArray();
            }
        }
    }

    private static async Task<bool> RunLiveRelayE2ETest(string relayUrl, string relaySecret)
    {
        string pid = RemoteProtocol.GeneratePartnerId();
        string pin = RemoteProtocol.GenerateSessionPin();
        string room = RemoteProtocol.DeriveRelayRoomToken(pid);

        E2ESessionCipher hostCipher, viewerCipher;
        if (!RunHandshake(pid, pin, pid, pin, out hostCipher, out viewerCipher)) return false;
        using (hostCipher)
        using (viewerCipher)
        using (ClientWebSocket host = await ConnectRelayAsync(relayUrl, "host", room, relaySecret, "registered").ConfigureAwait(false))
        using (ClientWebSocket viewer = await ConnectRelayAsync(relayUrl, "client", room, relaySecret, "peer_joined").ConfigureAwait(false))
        using (var cts = new CancellationTokenSource(10000))
        {
            string hostJoined = await ReceiveTextAsync(host, cts.Token).ConfigureAwait(false);
            if (hostJoined == null || !hostJoined.Contains("peer_joined")) return false;

            // Viewer -> host: key event
            byte[] keyPacket = viewerCipher.EncryptPacket(RemotePacketType.KeyEvent, PacketCodec.EncodeKeyEvent(false, 0x41));
            await viewer.SendAsync(new ArraySegment<byte>(keyPacket), WebSocketMessageType.Binary, true, cts.Token).ConfigureAwait(false);
            byte[] gotKey = await ReceiveBinaryAsync(host, cts.Token).ConfigureAwait(false);
            RemotePacketType type; byte[] payload;
            bool kUp; ushort kVk;
            if (gotKey == null || !hostCipher.TryDecryptPacket(gotKey, out type, out payload) || type != RemotePacketType.KeyEvent ||
                !PacketCodec.TryDecodeKeyEvent(payload, out kUp, out kVk) || kUp || kVk != 0x41)
                return false;

            // Host -> viewer: 48KB screen frame
            byte[] jpeg = new byte[49152];
            for (int i = 0; i < jpeg.Length; i++) jpeg[i] = (byte)((i * 31 + 7) & 0xFF);
            byte[] framePacket = hostCipher.EncryptPacket(RemotePacketType.ScreenFrame, PacketCodec.EncodeScreenFrame(1280, 720, jpeg));
            await host.SendAsync(new ArraySegment<byte>(framePacket), WebSocketMessageType.Binary, true, cts.Token).ConfigureAwait(false);
            byte[] gotFrame = await ReceiveBinaryAsync(viewer, cts.Token).ConfigureAwait(false);
            int w, h; byte[] rjpg;
            if (gotFrame == null || !viewerCipher.TryDecryptPacket(gotFrame, out type, out payload) || type != RemotePacketType.ScreenFrame ||
                !PacketCodec.TryDecodeScreenFrame(payload, out w, out h, out rjpg) || w != 1280 || h != 720 || rjpg.Length != jpeg.Length)
                return false;
            for (int i = 0; i < jpeg.Length; i++)
            {
                if (rjpg[i] != jpeg[i]) return false;
            }
            return true;
        }
    }

    private static async Task<bool> RunBadSecretTest(string relayUrl, string badSecret)
    {
        try
        {
            using (await ConnectRelayAsync(relayUrl, "host", RelayHelper.GenerateRoomToken(), badSecret, "registered").ConfigureAwait(false))
            {
                return false;
            }
        }
        catch
        {
            return true;
        }
    }

    private static async Task<bool> RunHostLeftTest(string relayUrl, string relaySecret)
    {
        string room = RelayHelper.GenerateRoomToken();
        ClientWebSocket host = await ConnectRelayAsync(relayUrl, "host", room, relaySecret, "registered").ConfigureAwait(false);
        using (ClientWebSocket viewer = await ConnectRelayAsync(relayUrl, "client", room, relaySecret, "peer_joined").ConfigureAwait(false))
        using (var cts = new CancellationTokenSource(5000))
        {
            // CloseOutputAsync: on .NET Framework, CloseAsync throws if an unread message (the relay's
            // peer_joined) is still queued on the host socket.
            try { await host.CloseOutputAsync(WebSocketCloseStatus.NormalClosure, "bye", cts.Token).ConfigureAwait(false); }
            catch (WebSocketException) { }
            finally { host.Dispose(); }
            try
            {
                string txt = await ReceiveTextAsync(viewer, cts.Token).ConfigureAwait(false);
                return txt != null && txt.Contains("peer_left");
            }
            catch (OperationCanceledException)
            {
                return false;
            }
        }
    }
}
