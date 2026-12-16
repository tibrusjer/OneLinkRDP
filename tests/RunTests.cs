using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Net.Sockets;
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

        // 7. InviteCodec encode/decode & security validation tests
        string inviteCode = InviteCodec.Encode(new InvitePayload
        {
            Name = "Terje-Office",
            Host = "100.88.12.34",
            Port = 3389,
            Username = "CORP\\terje",
            AdminSession = true
        });
        Assert(inviteCode.StartsWith("SRDP1:"), "Invite code uses SRDP1 prefix");
        string decErr;
        var decoded = InviteCodec.Decode(inviteCode, out decErr);
        Assert(decoded != null && decErr == null && decoded.Name == "Terje-Office" && decoded.Host == "100.88.12.34" && decoded.Username == "CORP\\terje",
            "InviteCodec round-trip decode succeeds");

        string badInviteErr;
        var badInvite = InviteCodec.Decode("SRDP1:" + Convert.ToBase64String(System.Text.Encoding.UTF8.GetBytes("{\"Name\":\"Bad\",\"Host\":\"1.2.3.4\\r\\ndrivestoredirect:s:*\",\"Port\":3389}")), out badInviteErr);
        Assert(badInvite == null && badInviteErr != null, "InviteCodec rejects CRLF host injection inside invite payload");

        string badPrefixErr;
        Assert(InviteCodec.Decode("NOTVALID:abc", out badPrefixErr) == null, "InviteCodec rejects unknown prefix");

        // 7b. srdp:// share link encode/decode & password-rejection tests
        string shareLink = InviteCodec.EncodeLink(new InvitePayload
        {
            Name = "SERVER",
            Host = "192.168.50.180",
            Port = 3389,
            Username = "SERVER\\terje",
            AdminSession = true
        });
        Assert(shareLink.StartsWith("srdp://connect?"), "Share link uses srdp://connect? scheme");
        Assert(InviteCodec.IsShareLink(shareLink), "IsShareLink detects srdp:// links");
        string linkErr;
        var decodedLink = InviteCodec.Decode(shareLink, out linkErr);
        Assert(decodedLink != null && linkErr == null && decodedLink.Name == "SERVER" && decodedLink.Host == "192.168.50.180" && decodedLink.Username == "SERVER\\terje" && decodedLink.AdminSession,
            "srdp:// share link round-trip decode succeeds");

        string pwdLinkErr;
        Assert(InviteCodec.Decode("srdp://connect?name=PC&host=192.168.50.180&password=secret", out pwdLinkErr) == null && pwdLinkErr != null,
            "srdp:// share link rejects embedded password parameters");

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

        // 12. Relay URL validation, token generation, and dual LAN+Internet srdp:// link tests
        string rErr;
        Assert(RelayHelper.NormalizeAndValidateRelayUrl("https://my-relay.fly.dev", out rErr) == "wss://my-relay.fly.dev/ws" && rErr == null,
            "https:// relay URL normalized to wss://.../ws");
        Assert(RelayHelper.NormalizeAndValidateRelayUrl("ws://evil.example.com", out rErr) == null && rErr != null,
            "Plaintext ws:// rejected for non-loopback relay hosts");
        Assert(RelayHelper.NormalizeAndValidateRelayUrl("ws://127.0.0.1:8080", out rErr) == "ws://127.0.0.1:8080/ws",
            "Loopback ws://127.0.0.1 allowed for local dev/testing");

        string genToken = RelayHelper.GenerateRoomToken();
        Assert(RelayHelper.IsValidRoomToken(genToken) && genToken.Length >= 40, "Generated 256-bit room token valid");

        string internetOnlyLink = InviteCodec.EncodeLink(new InvitePayload
        {
            Name = "Alex",
            Host = null,
            Port = 3389,
            Username = "GENERALSEKRET\u00C6R\\post",
            AdminSession = true,
            RelayUrl = "wss://relay.limadd.com",
            RoomToken = genToken
        });
        string inetErr;
        var decodedInet = InviteCodec.Decode(internetOnlyLink, out inetErr);
        Assert(!internetOnlyLink.Contains("192.168") && !internetOnlyLink.Contains("host=") &&
               decodedInet != null && inetErr == null && decodedInet.RelayUrl == "wss://relay.limadd.com/ws" && decodedInet.RoomToken == genToken,
            "Pure internet srdp:// link omits local IP and round-trips cleanly");

        string dualLink = InviteCodec.EncodeLink(new InvitePayload
        {
            Name = "Alex (\u00D8st)",
            Host = "192.168.1.16",
            Port = 3389,
            Username = "GENERALSEKRET\u00C6R\\post",
            AdminSession = true,
            RelayUrl = "wss://my-relay.fly.dev",
            RoomToken = genToken
        });
        string dualErr;
        var decodedDual = InviteCodec.Decode(dualLink, out dualErr);
        Assert(decodedDual != null && dualErr == null && decodedDual.Host == "192.168.1.16" &&
               decodedDual.Username == "GENERALSEKRET\u00C6R\\post" &&
               decodedDual.RelayUrl == "wss://my-relay.fly.dev/ws" && decodedDual.RoomToken == genToken,
            "Dual LAN+Internet srdp:// link round-trip decode preserves Unicode username, LAN IP, and WSS relay room");
        Assert(PeerDiscoveryService.ValidateFriendlyName("Generalsekret\u00E6r PC") == null,
            "Unicode Norwegian friendly PC name accepted");

        // 13. Live End-to-End Relay Integration Test (TCP Client -> RelayClientBridge -> Node WS Relay -> RelayHostBridge -> Mock Local RDP TCP)
        if (args != null && args.Length >= 2)
        {
            string liveRelayUrl = args[0];
            string liveSecret = args[1];
            bool e2eOk = RunLiveRelayE2ETest(liveRelayUrl, liveSecret).GetAwaiter().GetResult();
            Assert(e2eOk, "Live E2E binary TCP tunnel through Node.js WebSocket relay round-tripped 16KB byte-for-byte");

            bool badSecretRejected = RunBadSecretTest(liveRelayUrl, "wrong-secret").GetAwaiter().GetResult();
            Assert(badSecretRejected, "Relay server rejected unauthorized X-Relay-Secret");

            bool eofPropagated = RunLocalClosedEofTest(liveRelayUrl, liveSecret).GetAwaiter().GetResult();
            Assert(eofPropagated, "Host local_closed cleanly propagates EOF to client TCP socket without hanging");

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

        Console.WriteLine(string.Format("=== Results: {0} passed, {1} failed ===", _passed, _failed));
        return _failed == 0 ? 0 : 1;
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

    private static async Task<bool> RunLocalClosedEofTest(string relayUrl, string relaySecret)
    {
        var mockRdp = new TcpListener(IPAddress.Loopback, 0);
        mockRdp.Start();
        int mockPort = ((IPEndPoint)mockRdp.LocalEndpoint).Port;

        // Immediately accept and close to simulate RDP rejecting/closing connection
        var closeTask = Task.Run(async () =>
        {
            using (TcpClient accepted = await mockRdp.AcceptTcpClientAsync().ConfigureAwait(false))
            {
                await Task.Delay(50).ConfigureAwait(false);
            }
        });

        try
        {
            string room = RelayHelper.GenerateRoomToken();
            using (var hostBridge = new RelayHostBridge(relayUrl, room, mockPort, relaySecret))
            {
                await hostBridge.StartAsync().ConfigureAwait(false);
                using (var clientBridge = new RelayClientBridge(relayUrl, room, relaySecret))
                {
                    int localPort = await clientBridge.StartAsync().ConfigureAwait(false);
                    using (var viewerTcp = new TcpClient())
                    {
                        await viewerTcp.ConnectAsync(RelayClientBridge.TunnelBindAddress, localPort).ConfigureAwait(false);
                        NetworkStream ns = viewerTcp.GetStream();
                        byte[] buf = new byte[64];
                        Task<int> readTask = ns.ReadAsync(buf, 0, buf.Length);
                        Task finished = await Task.WhenAny(readTask, Task.Delay(3000)).ConfigureAwait(false);
                        await Task.WhenAny(closeTask, Task.Delay(1000)).ConfigureAwait(false);
                        return finished == readTask && readTask.Result == 0;
                    }
                }
            }
        }
        finally
        {
            try { mockRdp.Stop(); } catch { }
        }
    }

    private static async Task<bool> RunBadSecretTest(string relayUrl, string badSecret)
    {
        try
        {
            using (var host = new RelayHostBridge(relayUrl, RelayHelper.GenerateRoomToken(), 3389, badSecret))
            {
                await host.StartAsync().ConfigureAwait(false);
                return false;
            }
        }
        catch
        {
            return true;
        }
    }

    private static async Task<bool> RunLiveRelayE2ETest(string relayUrl, string relaySecret)
    {
        var mockRdp = new TcpListener(IPAddress.Loopback, 0);
        mockRdp.Start();
        int mockPort = ((IPEndPoint)mockRdp.LocalEndpoint).Port;

        // Echo server simulating local RDP socket
        var echoTask = Task.Run(async () =>
        {
            using (TcpClient accepted = await mockRdp.AcceptTcpClientAsync().ConfigureAwait(false))
            using (NetworkStream ns = accepted.GetStream())
            {
                byte[] buf = new byte[4096];
                int total = 0;
                while (total < 16384)
                {
                    int n = await ns.ReadAsync(buf, 0, buf.Length).ConfigureAwait(false);
                    if (n <= 0) break;
                    await ns.WriteAsync(buf, 0, n).ConfigureAwait(false);
                    total += n;
                }
            }
        });

        try
        {
            string room = RelayHelper.GenerateRoomToken();
            using (var hostBridge = new RelayHostBridge(relayUrl, room, mockPort, relaySecret))
            {
                await hostBridge.StartAsync().ConfigureAwait(false);
                using (var clientBridge = new RelayClientBridge(relayUrl, room, relaySecret))
                {
                    int localPort = await clientBridge.StartAsync().ConfigureAwait(false);

                    byte[] payload = new byte[16384];
                    for (int i = 0; i < payload.Length; i++) payload[i] = (byte)((i * 31 + 7) & 0xFF);

                    byte[] received = new byte[payload.Length];
                    using (var viewerTcp = new TcpClient())
                    {
                        await viewerTcp.ConnectAsync(RelayClientBridge.TunnelBindAddress, localPort).ConfigureAwait(false);
                        NetworkStream ns = viewerTcp.GetStream();
                        await ns.WriteAsync(payload, 0, payload.Length).ConfigureAwait(false);

                        int got = 0;
                        while (got < received.Length)
                        {
                            int n = await ns.ReadAsync(received, got, received.Length - got).ConfigureAwait(false);
                            if (n <= 0) break;
                            got += n;
                        }
                        if (got != payload.Length) return false;
                    }

                    for (int i = 0; i < payload.Length; i++)
                    {
                        if (received[i] != payload[i]) return false;
                    }

                    await Task.WhenAny(echoTask, Task.Delay(2000)).ConfigureAwait(false);
                    return true;
                }
            }
        }
        finally
        {
            try { mockRdp.Stop(); } catch { }
        }
    }
}
