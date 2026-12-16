using System;
using System.Collections;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading.Tasks;
using System.Web.Script.Serialization;

namespace SecureRdpManager
{
    public class UpdateCheckResult
    {
        public bool Success { get; set; }
        public bool UpdateAvailable { get; set; }
        public string CurrentVersion { get; set; }
        public string LatestVersion { get; set; }
        public string DownloadUrl { get; set; }
        public string ReleaseUrl { get; set; }
        public string ExpectedSha256 { get; set; }
        public string ReleaseNotes { get; set; }
        public string ErrorMessage { get; set; }
    }

    /// <summary>
    /// Secure HTTPS-only update checker supporting both custom latest.json manifests
    /// and GitHub Releases API endpoints, with TLS 1.2 enforcement and SHA-256 verification.
    /// </summary>
    public static class UpdateChecker
    {
        private const int MaxManifestBytes = 1024 * 1024; // 1 MB
        private const long MaxBinaryBytes = 50L * 1024 * 1024; // 50 MB
        /// <summary>Release asset the in-app updater swaps in place of the running exe.</summary>
        public const string AppExeAssetName = "OneLinkRDP.exe";

        public static bool IsInstallerAssetName(string name)
        {
            if (string.IsNullOrEmpty(name)) return false;
            return name.IndexOf("setup", StringComparison.OrdinalIgnoreCase) >= 0 ||
                   name.IndexOf("install", StringComparison.OrdinalIgnoreCase) >= 0;
        }

        private static readonly Regex Sha256Regex = new Regex("^[A-Fa-f0-9]{64}$", RegexOptions.Compiled);

        public static bool IsValidHttpsUrl(string url)
        {
            if (string.IsNullOrWhiteSpace(url))
                return false;

            string trimmed = url.Trim();
            for (int i = 0; i < trimmed.Length; i++)
            {
                if (char.IsControl(trimmed[i]))
                    return false;
            }

            Uri uri;
            if (!Uri.TryCreate(trimmed, UriKind.Absolute, out uri))
                return false;

            return string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase) &&
                   !string.IsNullOrWhiteSpace(uri.Host);
        }

        public static Version ParseVersion(string raw)
        {
            if (string.IsNullOrWhiteSpace(raw))
                return null;

            string s = raw.Trim();
            if (s.StartsWith("v", StringComparison.OrdinalIgnoreCase))
                s = s.Substring(1);

            // Strip pre-release or build metadata (-rc1, +build)
            int cut = s.IndexOfAny(new[] { '-', '+' });
            if (cut > 0)
                s = s.Substring(0, cut);

            // Normalize single/two-part versions like "2" or "1.2" -> "1.2.0"
            string[] parts = s.Split('.');
            if (parts.Length == 1) s = parts[0] + ".0.0";
            else if (parts.Length == 2) s = parts[0] + "." + parts[1] + ".0";

            Version parsed;
            if (!Version.TryParse(s, out parsed))
                return null;

            int build = parsed.Build < 0 ? 0 : parsed.Build;
            int rev = parsed.Revision < 0 ? 0 : parsed.Revision;
            return new Version(parsed.Major, parsed.Minor, build, rev);
        }

        public static bool IsNewerVersion(string latestRaw, string currentRaw)
        {
            Version latest = ParseVersion(latestRaw);
            Version current = ParseVersion(currentRaw);
            if (latest == null || current == null)
                return false;
            return latest > current;
        }

        public static UpdateCheckResult ParseManifestJson(string json, string currentVersion)
        {
            var result = new UpdateCheckResult
            {
                CurrentVersion = currentVersion
            };

            if (string.IsNullOrWhiteSpace(json))
            {
                result.ErrorMessage = "Empty update manifest.";
                return result;
            }

            try
            {
                var serializer = new JavaScriptSerializer { MaxJsonLength = MaxManifestBytes };
                var root = serializer.DeserializeObject(json) as Dictionary<string, object>;
                if (root == null)
                {
                    result.ErrorMessage = "Update manifest is not a JSON object.";
                    return result;
                }

                // Support both custom latest.json and GitHub Releases API
                string version = GetString(root, "version") ?? GetString(root, "tag_name");
                string downloadUrl = GetString(root, "downloadUrl") ?? GetString(root, "download_url");
                string releaseUrl = GetString(root, "releaseUrl") ?? GetString(root, "release_url") ?? GetString(root, "html_url");
                string sha256 = GetString(root, "sha256");
                string notes = GetString(root, "notes") ?? GetString(root, "body") ?? "";

                // If GitHub Releases API, pick the app's .exe asset. Releases also carry an
                // installer (OneLinkSetup-x.y.z.exe), which must never replace OneLinkRDP.exe.
                if (string.IsNullOrWhiteSpace(downloadUrl))
                {
                    object assetsObj;
                    if (root.TryGetValue("assets", out assetsObj))
                    {
                        var assets = assetsObj as IEnumerable;
                        if (assets != null)
                        {
                            Dictionary<string, object> chosen = null;
                            foreach (object item in assets)
                            {
                                var asset = item as Dictionary<string, object>;
                                if (asset == null) continue;
                                string assetName = GetString(asset, "name") ?? "";
                                string assetUrl = GetString(asset, "browser_download_url") ?? "";
                                if (!assetName.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) || !IsValidHttpsUrl(assetUrl))
                                    continue;
                                if (string.Equals(assetName, AppExeAssetName, StringComparison.OrdinalIgnoreCase))
                                {
                                    chosen = asset;
                                    break;
                                }
                                if (chosen == null && !IsInstallerAssetName(assetName))
                                    chosen = asset;
                            }
                            if (chosen != null)
                            {
                                downloadUrl = GetString(chosen, "browser_download_url");
                                string digest = GetString(chosen, "digest") ?? "";
                                if (string.IsNullOrWhiteSpace(sha256) && digest.StartsWith("sha256:", StringComparison.OrdinalIgnoreCase))
                                    sha256 = digest.Substring("sha256:".Length).Trim();
                            }
                        }
                    }
                    // Also allow SHA256: <64-hex> inside GitHub release body notes
                    if (string.IsNullOrWhiteSpace(sha256) && !string.IsNullOrWhiteSpace(notes))
                    {
                        var shaMatch = Regex.Match(notes, @"SHA256\s*:\s*([A-Fa-f0-9]{64})", RegexOptions.IgnoreCase);
                        if (shaMatch.Success)
                            sha256 = shaMatch.Groups[1].Value.Trim();
                    }
                }

                if (ParseVersion(version) == null)
                {
                    result.ErrorMessage = "Update manifest is missing a valid 'version' or 'tag_name'.";
                    return result;
                }

                // Strictly enforce HTTPS on download and release URLs
                if (!string.IsNullOrWhiteSpace(downloadUrl) && !IsValidHttpsUrl(downloadUrl))
                    downloadUrl = null;
                if (!string.IsNullOrWhiteSpace(releaseUrl) && !IsValidHttpsUrl(releaseUrl))
                    releaseUrl = null;

                if (!string.IsNullOrWhiteSpace(sha256))
                {
                    sha256 = sha256.Trim();
                    if (!Sha256Regex.IsMatch(sha256))
                    {
                        result.ErrorMessage = "Update manifest contains an invalid SHA-256 checksum.";
                        return result;
                    }
                }

                result.Success = true;
                result.LatestVersion = version.Trim().TrimStart('v', 'V');
                result.DownloadUrl = downloadUrl;
                result.ReleaseUrl = releaseUrl;
                result.ExpectedSha256 = sha256;
                result.ReleaseNotes = notes.Trim();
                result.UpdateAvailable = IsNewerVersion(result.LatestVersion, currentVersion);
                return result;
            }
            catch (Exception ex)
            {
                result.ErrorMessage = "Failed to parse update manifest: " + ex.Message;
                return result;
            }
        }

        public static Task<UpdateCheckResult> CheckForUpdateAsync(string feedUrl, string currentVersion)
        {
            return Task.Run(() =>
            {
                if (!IsValidHttpsUrl(feedUrl))
                {
                    return new UpdateCheckResult
                    {
                        Success = false,
                        CurrentVersion = currentVersion,
                        ErrorMessage = "Update feed URL must be a valid https:// URL."
                    };
                }

                try
                {
                    ServicePointManager.SecurityProtocol |= SecurityProtocolType.Tls12;
                    var req = (HttpWebRequest)WebRequest.Create(feedUrl.Trim());
                    req.Method = "GET";
                    req.UserAgent = "OneLinkRDP/" + currentVersion;
                    req.Accept = "application/json";
                    req.Timeout = 8000;
                    req.ReadWriteTimeout = 8000;

                    using (var resp = (HttpWebResponse)req.GetResponse())
                    using (var stream = resp.GetResponseStream())
                    {
                        if (stream == null)
                            return new UpdateCheckResult { Success = false, CurrentVersion = currentVersion, ErrorMessage = "Empty server response." };

                        using (var ms = new MemoryStream())
                        {
                            byte[] buffer = new byte[8192];
                            int total = 0;
                            int read;
                            while ((read = stream.Read(buffer, 0, buffer.Length)) > 0)
                            {
                                total += read;
                                if (total > MaxManifestBytes)
                                    return new UpdateCheckResult { Success = false, CurrentVersion = currentVersion, ErrorMessage = "Update manifest exceeded size limit." };
                                ms.Write(buffer, 0, read);
                            }

                            string json = Encoding.UTF8.GetString(ms.ToArray());
                            return ParseManifestJson(json, currentVersion);
                        }
                    }
                }
                catch (Exception ex)
                {
                    return new UpdateCheckResult
                    {
                        Success = false,
                        CurrentVersion = currentVersion,
                        ErrorMessage = ex.Message
                    };
                }
            });
        }

        public static string ComputeFileSha256(string filePath)
        {
            using (var sha = SHA256.Create())
            using (var fs = File.OpenRead(filePath))
            {
                byte[] hash = sha.ComputeHash(fs);
                var sb = new StringBuilder(64);
                for (int i = 0; i < hash.Length; i++)
                    sb.Append(hash[i].ToString("x2"));
                return sb.ToString();
            }
        }

        public static Task<string> DownloadAndVerifyAsync(UpdateCheckResult update)
        {
            return Task.Run(() =>
            {
                if (update == null || !IsValidHttpsUrl(update.DownloadUrl))
                    throw new InvalidOperationException("No valid HTTPS download URL was provided.");

                string localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
                string updateDir = Path.Combine(localAppData, "OneLinkRDP", "updates");
                if (!Directory.Exists(updateDir))
                    Directory.CreateDirectory(updateDir);

                string safeVer = Regex.Replace(update.LatestVersion ?? "new", @"[^A-Za-z0-9._\-]", "_");
                string targetPath = Path.Combine(updateDir, "OneLinkRDP_v" + safeVer + ".exe");

                ServicePointManager.SecurityProtocol |= SecurityProtocolType.Tls12;
                var req = (HttpWebRequest)WebRequest.Create(update.DownloadUrl);
                req.Method = "GET";
                req.UserAgent = "OneLinkRDP/" + AppVersion.Current;
                req.Timeout = 15000;
                req.ReadWriteTimeout = 30000;

                try
                {
                    using (var resp = (HttpWebResponse)req.GetResponse())
                    using (var stream = resp.GetResponseStream())
                    using (var fs = File.Create(targetPath))
                    {
                        if (stream == null)
                            throw new IOException("Server returned an empty download stream.");

                        byte[] buffer = new byte[16384];
                        long total = 0;
                        int read;
                        while ((read = stream.Read(buffer, 0, buffer.Length)) > 0)
                        {
                            total += read;
                            if (total > MaxBinaryBytes)
                                throw new IOException("Downloaded file exceeded 50 MB safety limit.");
                            fs.Write(buffer, 0, read);
                        }
                    }

                    // Verify Windows PE executable header ("MZ")
                    byte[] header = new byte[2];
                    using (var fs = File.OpenRead(targetPath))
                    {
                        if (fs.Read(header, 0, 2) < 2 || header[0] != 0x4D || header[1] != 0x5A)
                            throw new InvalidDataException("Downloaded file is not a valid Windows executable.");
                    }

                    // Verify SHA-256 hash when provided in manifest
                    if (!string.IsNullOrWhiteSpace(update.ExpectedSha256))
                    {
                        string actual = ComputeFileSha256(targetPath);
                        if (!string.Equals(actual, update.ExpectedSha256.Trim(), StringComparison.OrdinalIgnoreCase))
                        {
                            throw new InvalidDataException(string.Format(
                                "Security error: SHA-256 checksum mismatch! Expected {0}, got {1}. Download rejected.",
                                update.ExpectedSha256, actual));
                        }
                    }

                    return targetPath;
                }
                catch
                {
                    try { if (File.Exists(targetPath)) File.Delete(targetPath); } catch { }
                    throw;
                }
            });
        }

        public static void ApplyUpdateAndRestart(string downloadedExePath)
        {
            string currentExe = Process.GetCurrentProcess().MainModule.FileName;
            string currentDir = Path.GetDirectoryName(currentExe);
            int currentPid = Process.GetCurrentProcess().Id;

            // Quick writeability check before launching swap script
            string probe = Path.Combine(currentDir, ".srdp_update_probe_" + Guid.NewGuid().ToString("N"));
            File.WriteAllText(probe, "ok");
            File.Delete(probe);

            string updateDir = Path.GetDirectoryName(downloadedExePath);
            string scriptPath = Path.Combine(updateDir, "apply-update.ps1");

            string psScript =
@"param([int]$TargetPid, [string]$NewExe, [string]$DestExe)
$deadline = (Get-Date).AddSeconds(15)
while ((Get-Process -Id $TargetPid -ErrorAction SilentlyContinue) -and ((Get-Date) -lt $deadline)) {
    Start-Sleep -Milliseconds 250
}
try {
    Copy-Item -LiteralPath $DestExe -Destination ($DestExe + '.bak') -Force -ErrorAction SilentlyContinue
    $copied = $false
    for ($i = 0; $i -lt 5; $i++) {
        try {
            Copy-Item -LiteralPath $NewExe -Destination $DestExe -Force
            $copied = $true
            break
        } catch {
            Start-Sleep -Milliseconds 300
        }
    }
    if (-not $copied) { throw 'Could not overwrite executable after 5 attempts.' }
    Remove-Item -LiteralPath $NewExe -Force -ErrorAction SilentlyContinue
    Start-Process -FilePath $DestExe
} catch {
    Add-Type -AssemblyName System.Windows.Forms
    [System.Windows.Forms.MessageBox]::Show('Update failed: ' + $_.Exception.Message, 'OneLink RDP Update') | Out-Null
}
";
            File.WriteAllText(scriptPath, psScript, new UTF8Encoding(true));

            string psExe = Path.Combine(Environment.SystemDirectory, @"WindowsPowerShell\v1.0\powershell.exe");
            var psi = new ProcessStartInfo
            {
                FileName = psExe,
                Arguments = string.Format(
                    "-NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File \"{0}\" -TargetPid {1} -NewExe \"{2}\" -DestExe \"{3}\"",
                    scriptPath, currentPid, downloadedExePath, currentExe),
                UseShellExecute = false,
                CreateNoWindow = true
            };
            Process.Start(psi);
        }

        private static string GetString(Dictionary<string, object> dict, string key)
        {
            object val;
            if (dict.TryGetValue(key, out val) && val != null)
                return val.ToString();
            return null;
        }
    }
}
