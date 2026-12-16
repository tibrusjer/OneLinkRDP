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
        Assert(AppVersion.DefaultUpdateFeedUrl == "https://api.github.com/repos/tibrusjer/OneLinkRDP/releases/latest",
            "Built-in DefaultUpdateFeedUrl points to tibrusjer/OneLinkRDP GitHub Releases API");
        Assert(AppVersion.DefaultRelayUrl == "wss://relay.limadd.com",
            "Built-in DefaultRelayUrl points to wss://relay.limadd.com");
        Assert(new AppSettings().AutoStartInternetShare == true,
            "AutoStartInternetShare defaults to true for automatic internet links");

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
        }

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

        public static async Task<MockViewer> ConnectAsync(string relayUrl, string secret, string partnerId)
        {
            var v = new MockViewer();
            if (!string.IsNullOrEmpty(secret)) v._ws.Options.SetRequestHeader("X-Relay-Secret", secret);
            string err;
            string norm = RelayHelper.NormalizeAndValidateRelayUrl(relayUrl, out err);
            await v._ws.ConnectAsync(RelayHelper.BuildWsEndpoint(norm, "client", RemoteProtocol.DeriveRelayRoomToken(partnerId)), System.Threading.CancellationToken.None).ConfigureAwait(false);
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

    private static void RunLiveRemoteControlTests(string relayUrl, string secret)
    {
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
