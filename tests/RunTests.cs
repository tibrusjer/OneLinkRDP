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
        }

        // 14. TeamViewer-style Partner ID, PIN, E2E AES-256+HMAC-SHA256 cipher, and PacketCodec tests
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

        using (var cipherOk = new E2ESessionCipher("482 915 307", "739412"))
        using (var cipherWrong = new E2ESessionCipher("482 915 307", "000000"))
        {
            byte[] sampleJpeg = new byte[] { 0xFF, 0xD8, 0xFF, 0xE0, 1, 2, 3, 4 };
            byte[] framePayload = PacketCodec.EncodeScreenFrame(1920, 1080, sampleJpeg);
            byte[] encrypted = cipherOk.EncryptPacket(RemotePacketType.ScreenFrame, framePayload);

            RemotePacketType decType;
            byte[] decPayload;
            Assert(cipherOk.TryDecryptPacket(encrypted, out decType, out decPayload) && decType == RemotePacketType.ScreenFrame,
                "E2E AES-256+HMAC-SHA256 decrypts valid ScreenFrame");

            int rw, rh; byte[] rjpg;
            Assert(PacketCodec.TryDecodeScreenFrame(decPayload, out rw, out rh, out rjpg) && rw == 1920 && rh == 1080 && rjpg.Length == sampleJpeg.Length,
                "ScreenFrame codec round-trips dimensions and JPEG bytes");

            Assert(!cipherWrong.TryDecryptPacket(encrypted, out decType, out decPayload),
                "E2E cipher rejects frame encrypted with wrong Session PIN");

            byte[] tampered = (byte[])encrypted.Clone();
            tampered[20] ^= 0xFF;
            Assert(!cipherOk.TryDecryptPacket(tampered, out decType, out decPayload),
                "E2E HMAC-SHA256 rejects tampered ciphertext");
        }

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

        Console.WriteLine(string.Format("=== Results: {0} passed, {1} failed ===", _passed, _failed));
        return _failed == 0 ? 0 : 1;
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
