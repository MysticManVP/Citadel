using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Net;
using System.Net.Cache;
using System.Net.Security;
using System.Reflection;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using System.Web.Script.Serialization;
using Microsoft.Win32;

// How an update goes:
//   CheckAsync       GET <url>/Citadel.update, verify its signature, then read it.
//   DownloadAsync    GET <url>/Citadel.exe into the install folder; size and SHA-256 must match.
//   ApplyAndRestart  give the running exe the second name Citadel.previous.exe, put the new one in its place
//                    in one step, check it again, and start the previous exe as a watchdog. The app then exits.
//   watchdog         waits for the app to exit, checks the new exe once more while holding it open, starts
//                    it, and puts the previous one back unless the new one calls ConfirmStarted().
// There is a complete, signed Citadel.exe at the installed path at every moment, so a power cut or a killed
// watchdog leaves either the old or the new version, never nothing. update.state exists from just before the
// swap until the new version has started; if a new version is started without a watchdog and keeps failing,
// UndoIfStuck puts the previous one back.
// Nothing here writes to the data folder except the time of the last check, so pending uploads are untouched.
namespace Citadel
{
    /// <summary>Update address and public key(s). build.ps1 fills these in; empty means no updater.</summary>
    internal static partial class UpdateBuild
    {
        public static readonly string Url;
        public static readonly string PublicKeys;   // base64 CNG ECDSA P-256 public blobs, ';' separated

        static UpdateBuild()
        {
            string url = "", keys = "";
            Fill(ref url, ref keys);
            Url = url;
            PublicKeys = keys;
        }

        static partial void Fill(ref string url, ref string publicKeys);
    }

    internal sealed class UpdaterContext
    {
        public SetupContext Setup;              // install folder, running exe, data folder, registry
        public string Url = "";
        public string PublicKeys = "";
        public string CurrentVersion = "0.0.0";
        public int TimeoutMs = 30000;
        public TimeSpan DownloadDeadline = TimeSpan.FromMinutes(30);
        public int ConfirmSeconds = 120;
#if CITADEL_TEST
        /// <summary>Test builds only. build.ps1 never defines CITADEL_TEST.</summary>
        public bool AllowLoopbackHttp;
#endif

        public string PreviousExe { get { return Path.Combine(Setup.InstallDir, "Citadel.previous.exe"); } }
        public string FailedExe { get { return Path.Combine(Setup.InstallDir, "Citadel.failed.exe"); } }
        public string Download { get { return Path.Combine(Setup.InstallDir, "Citadel.download"); } }
        public string StateFile { get { return Path.Combine(Setup.InstallDir, "update.state"); } }
        public string RolledBackFile { get { return Path.Combine(Setup.InstallDir, "update.rolledback"); } }
        public string CheckStamp { get { return Path.Combine(Setup.DataRoot, "update-check"); } }

        public static UpdaterContext Default()
        {
            return new UpdaterContext
            {
                Setup = SetupContext.Default(),
                Url = UpdateBuild.Url,
                PublicKeys = UpdateBuild.PublicKeys,
                CurrentVersion = BuildInfo.Version
            };
        }
    }

    public sealed class Updater : IUpdater
    {
        const string ManifestName = "Citadel.update";
        const string ExeName = "Citadel.exe";
        const string Header = "citadel-update-1";
        const string WatchFlag = "--update-watch";
        const int ManifestCap = 64 * 1024;
        const long ExeCap = 300L * 1024 * 1024;
        const int MaxRedirects = 6;

        sealed class Manifest
        {
            public Version Version;
            public Version MinVersion;
            public long Size;
            public string Sha256;
            public string Notes;
        }

        readonly UpdaterContext _c;
        Manifest _offered, _downloaded;
        int _busy;

        public Updater() : this(UpdaterContext.Default()) { }

        internal Updater(UpdaterContext context) { _c = context; }

        public bool Configured
        { get { return !string.IsNullOrEmpty(_c.Url) && !string.IsNullOrEmpty(_c.PublicKeys); } }

        /// <summary>True if the daily automatic check has not run in the last 24 hours. Call this before
        /// an automatic CheckAsync; a check the user clicks does not need it.</summary>
        public static bool AutoCheckDue() { return AutoCheckDue(UpdaterContext.Default()); }

        internal static bool AutoCheckDue(UpdaterContext c)
        {
            try
            {
                long ticks;
                if (!long.TryParse(File.ReadAllText(c.CheckStamp), NumberStyles.None, CultureInfo.InvariantCulture, out ticks))
                    return true;
                long age = DateTime.UtcNow.Ticks - ticks;
                return age < 0 || age >= TimeSpan.TicksPerDay;
            }
            catch (IOException) { return true; }
            catch (UnauthorizedAccessException) { return true; }
        }

        // ================================================================ check

        public Task<UpdateInfo> CheckAsync()
        {
            return Task.Run(() => Guard("Could not check for updates.", CancellationToken.None, () =>
            {
                if (!Configured) return (UpdateInfo)null;
                StampCheck();
                var data = new MemoryStream();
                Fetch(ManifestName, data, ManifestCap, -1, null, CancellationToken.None);
                Manifest m = ReadManifest(data.ToArray());

                Version current = new Version(_c.CurrentVersion);
                if (m.Version <= current) { _offered = null; return null; }
                if (current < m.MinVersion)
                    throw new UpdateException("This version is too old to update itself. Download the new version from the project page.");
                _offered = m;
                return new UpdateInfo { Version = m.Version.ToString(3), Notes = m.Notes, SizeBytes = m.Size };
            }));
        }

        void StampCheck()
        {
            try
            {
                Directory.CreateDirectory(_c.Setup.DataRoot);
                File.WriteAllText(_c.CheckStamp, DateTime.UtcNow.Ticks.ToString(CultureInfo.InvariantCulture));
            }
            catch (IOException) { }
            catch (UnauthorizedAccessException) { }
        }

        /// <summary>The signature is checked over the exact bytes before any of them are parsed.</summary>
        Manifest ReadManifest(byte[] file)
        {
            const string bad = "The update information is not signed by the Citadel publisher, so it was ignored.";
            int first = Array.IndexOf(file, (byte)'\n');
            int second = first < 0 ? -1 : Array.IndexOf(file, (byte)'\n', first + 1);
            if (second < 0 || Encoding.ASCII.GetString(file, 0, first) != Header) throw new UpdateException(bad);
            byte[] signature;
            try { signature = Convert.FromBase64String(Encoding.ASCII.GetString(file, first + 1, second - first - 1)); }
            catch (FormatException) { throw new UpdateException(bad); }
            var body = new byte[file.Length - second - 1];
            Buffer.BlockCopy(file, second + 1, body, 0, body.Length);
            if (!SignatureValid(body, signature)) throw new UpdateException(bad);

            const string invalid = "The update information is not valid.";
            var d = new JavaScriptSerializer().DeserializeObject(Encoding.UTF8.GetString(body)) as Dictionary<string, object>;
            if (d == null || Field(d, "app") != "Citadel") throw new UpdateException(invalid);
            var m = new Manifest
            {
                Version = ParseVersion(Field(d, "version")),
                MinVersion = ParseVersion(Field(d, "minVersion")),
                Sha256 = Field(d, "sha256"),
                Notes = Field(d, "notes") ?? ""
            };
            object size;
            if (d.TryGetValue("size", out size) && (size is int || size is long)) m.Size = Convert.ToInt64(size, CultureInfo.InvariantCulture);
            if (m.Version == null || m.MinVersion == null || m.Size <= 0 || m.Size > ExeCap
                || m.Sha256 == null || !Regex.IsMatch(m.Sha256, @"\A[0-9A-Fa-f]{64}\z"))
                throw new UpdateException(invalid);
            m.Notes = Regex.Replace(m.Notes, @"[^\P{C}\n\t]", "");
            if (m.Notes.Length > 8000) m.Notes = m.Notes.Substring(0, 8000);
            return m;
        }

        bool SignatureValid(byte[] body, byte[] signature)
        {
            foreach (string text in _c.PublicKeys.Split(new[] { ';' }, StringSplitOptions.RemoveEmptyEntries))
            {
                try
                {
                    using (CngKey key = CngKey.Import(Convert.FromBase64String(text.Trim()), CngKeyBlobFormat.EccPublicBlob))
                    using (var ecdsa = new ECDsaCng(key))
                        if (ecdsa.KeySize == 256 && ecdsa.VerifyData(body, signature, HashAlgorithmName.SHA256)) return true;
                }
                catch (CryptographicException) { }
                catch (FormatException) { }
            }
            return false;
        }

        static string Field(Dictionary<string, object> d, string name)
        {
            object v;
            return d.TryGetValue(name, out v) ? v as string : null;
        }

        static Version ParseVersion(string s)
        {
            return s != null && Regex.IsMatch(s, @"\A[0-9]{1,9}\.[0-9]{1,9}\.[0-9]{1,9}\z") ? new Version(s) : null;
        }

        // ================================================================ download

        public Task DownloadAsync(UpdateInfo update, IProgress<double> progress, CancellationToken cancel)
        {
            return Task.Run(() => Guard("The update could not be downloaded.", cancel, () =>
            {
                RequireInstalled();
                Manifest m = _offered;
                if (m == null || update == null || update.Version != m.Version.ToString(3))
                    throw new UpdateException("Check for updates again.");
                if (Interlocked.Exchange(ref _busy, 1) != 0) throw new UpdateException("An update is already being downloaded.");
                bool done = false, created = false;
                try
                {
                    _downloaded = null;
                    File.Delete(_c.Download);
                    using (var file = new FileStream(_c.Download, FileMode.CreateNew, FileAccess.Write, FileShare.None))
                    using (var sha = SHA256.Create())
                    {
                        created = true;
                        using (var hashing = new CryptoStream(file, sha, CryptoStreamMode.Write))
                        {
                            Fetch(ExeName, hashing, m.Size, m.Size, progress, cancel);
                            hashing.FlushFinalBlock();
                            file.Flush(true);   // really on the disk, so a power cut cannot leave an empty exe
                        }
                        if (!string.Equals(Hex(sha.Hash), m.Sha256, StringComparison.OrdinalIgnoreCase))
                            throw new UpdateException("The downloaded update does not match what the publisher signed, so it was deleted.");
                    }
                    _downloaded = m;
                    done = true;
                }
                finally
                {
                    if (!done && created) TryDelete(_c.Download);
                    Interlocked.Exchange(ref _busy, 0);
                }
                return true;
            }));
        }

        void RequireInstalled()
        {
            if (!SamePath(_c.Setup.SourceExe, _c.Setup.InstalledExe))
                throw new UpdateException("Updates apply to the installed copy of Citadel. Start it from the Start menu.");
            using (WindowsIdentity me = WindowsIdentity.GetCurrent())
            {
                // With UAC on, an elevated process is one holding the administrator role. Updating must not happen there.
                if (new WindowsPrincipal(me).IsInRole(WindowsBuiltInRole.Administrator))
                    throw new UpdateException("Citadel does not update while running as administrator. Restart it normally.");
            }
        }

        // ================================================================ network

        bool Allowed(Uri u)
        {
            if (u.Scheme == Uri.UriSchemeHttps && u.UserInfo.Length == 0) return true;
#if CITADEL_TEST
            if (_c.AllowLoopbackHttp && u.Scheme == Uri.UriSchemeHttp && u.IsLoopback) return true;
#endif
            return false;
        }

        /// <summary>A GitHub release address redirects to GitHub's download hosts. Any other address may
        /// only redirect within its own host.</summary>
        internal static bool RedirectHostAllowed(Uri from, Uri to)
        {
            if (string.Equals(from.Host, "github.com", StringComparison.OrdinalIgnoreCase))
                return string.Equals(to.Host, "github.com", StringComparison.OrdinalIgnoreCase)
                    || to.Host.EndsWith(".githubusercontent.com", StringComparison.OrdinalIgnoreCase);
            return string.Equals(from.Host, to.Host, StringComparison.OrdinalIgnoreCase);
        }

        /// <summary>A plain GET: fixed User-Agent, no cookies, no identifiers. Redirects are followed by
        /// hand so that every hop can be checked. exact is the required length, or -1.</summary>
        void Fetch(string name, Stream target, long cap, long exact, IProgress<double> progress, CancellationToken cancel)
        {
            var baseUri = new Uri(_c.Url.EndsWith("/") ? _c.Url : _c.Url + "/");
            var uri = new Uri(baseUri, name);
            var clock = Stopwatch.StartNew();
            // Applies to this process's .NET HTTPS requests only.
            ServicePointManager.SecurityProtocol = SecurityProtocolType.Tls12;

            for (int hop = 0; hop <= MaxRedirects; hop++)
            {
                cancel.ThrowIfCancellationRequested();
                if (!Allowed(uri) || !RedirectHostAllowed(baseUri, uri))
                    throw new UpdateException("The update server pointed somewhere unprotected or unexpected, so it was refused.");
                var request = (HttpWebRequest)WebRequest.Create(uri);
                request.Method = "GET";
                request.UserAgent = "Citadel";
                request.AllowAutoRedirect = false;
                request.CookieContainer = null;
                request.KeepAlive = false;
                request.Timeout = _c.TimeoutMs;
                request.ReadWriteTimeout = _c.TimeoutMs;
                request.CachePolicy = new RequestCachePolicy(RequestCacheLevel.NoCacheNoStore);
                request.ServerCertificateValidationCallback = (s, cert, chain, errors) => errors == SslPolicyErrors.None;

                using (cancel.Register(request.Abort))
                using (var response = (HttpWebResponse)request.GetResponse())
                {
                    int code = (int)response.StatusCode;
                    if (code == 301 || code == 302 || code == 303 || code == 307 || code == 308)
                    {
                        string location = response.Headers[HttpResponseHeader.Location];
                        if (string.IsNullOrEmpty(location)) break;
                        uri = new Uri(uri, location);
                        continue;
                    }
                    if (code != 200) break;
                    long announced = response.ContentLength;
                    if (announced > cap || (exact >= 0 && announced >= 0 && announced != exact))
                        throw new UpdateException("The update server sent a file of the wrong size.");

                    using (Stream body = response.GetResponseStream())
                    {
                        var buffer = new byte[81920];
                        long total = 0;
                        double reported = 0;
                        int n;
                        while ((n = body.Read(buffer, 0, buffer.Length)) > 0)
                        {
                            cancel.ThrowIfCancellationRequested();
                            total += n;
                            if (total > cap) throw new UpdateException("The update server sent a file of the wrong size.");
                            if (clock.Elapsed > _c.DownloadDeadline) throw new UpdateException("The download took too long. Try again later.");
                            target.Write(buffer, 0, n);
                            if (progress != null && exact > 0 && (double)total / exact - reported >= 0.005)
                                progress.Report(reported = (double)total / exact);
                        }
                        if (exact >= 0 ? total != exact : announced >= 0 && total != announced)
                            throw new UpdateException("The download was cut short. Try again.");
                        if (progress != null) progress.Report(1);
                        return;
                    }
                }
            }
            throw new UpdateException("The update server did not return the file.");
        }

        /// <summary>Only UpdateException and cancellation leave here, so no address or path reaches a message.</summary>
        static T Guard<T>(string failure, CancellationToken cancel, Func<T> work)
        {
            try { return work(); }
            catch (Exception e)
            {
                if (cancel.IsCancellationRequested) throw new OperationCanceledException(cancel);
                if (e is UpdateException) throw;
                if (e is WebException || e is IOException && !(e is FileNotFoundException))
                    throw new UpdateException(failure + " Check your internet connection and free disk space.");
                throw new UpdateException(failure);
            }
        }

        // ================================================================ swap

        public void ApplyAndRestart(UpdateInfo update)
        {
            Guard("The update could not be installed. The current version is unchanged.", CancellationToken.None, () =>
            {
                RequireInstalled();
                Manifest m = _downloaded;
                if (m == null || update == null || update.Version != m.Version.ToString(3) || !File.Exists(_c.Download))
                    throw new UpdateException("Download the update again.");
                string exe = _c.Setup.InstalledExe;
                if (Setup.FileVersion(exe) >= m.Version)     // someone ran a newer download meanwhile
                    throw new UpdateException("A newer version is already installed. Quit Citadel and open it again to use it.");

                File.Delete(_c.RolledBackFile);
                if (File.Exists(_c.PreviousExe))
                {
                    try { File.Delete(_c.PreviousExe); }
                    catch (UnauthorizedAccessException) { File.Move(_c.PreviousExe, exe + ".old-" + Guid.NewGuid().ToString("N")); }
                }
                File.WriteAllText(_c.StateFile, m.Version.ToString(3) + "\n");
                bool started = false;
                try
                {
                    if (!Setup.AddName(exe, _c.PreviousExe) || !Setup.ReplaceAtomically(_c.Download, exe))
                    {
                        // This drive has no second names: rename the running exe away first.
                        TryDelete(_c.PreviousExe);
                        File.Move(exe, _c.PreviousExe);
                        File.Move(_c.Download, exe);
                    }
                    using (var held = new FileStream(exe, FileMode.Open, FileAccess.Read, FileShare.Read))
                    {
                        if (held.Length != m.Size || !string.Equals(Sha256(held), m.Sha256, StringComparison.OrdinalIgnoreCase))
                            throw new UpdateException("The update file changed after it was checked, so it was not installed.");
                        var watchdog = new ProcessStartInfo(_c.PreviousExe,
                            WatchFlag + " " + Process.GetCurrentProcess().Id + " " + m.Sha256 + " " + _c.ConfirmSeconds)
                        { UseShellExecute = false, WorkingDirectory = _c.Setup.InstallDir };
                        using (Process.Start(watchdog)) { }
                        started = true;
                    }
                }
                finally
                {
                    if (!started)
                    {
                        _downloaded = null;
                        if (File.Exists(_c.PreviousExe)) PutBack(_c.PreviousExe, exe);
                        TryDelete(_c.StateFile);
                    }
                }
                return true;
            });
        }

        static void PutBack(string previous, string exe)
        {
            if (Setup.ReplaceAtomically(previous, exe)) return;
            // exe is running, or something else has it open.
            string aside = exe + ".old-" + Guid.NewGuid().ToString("N");
            if (Setup.AddName(exe, aside) && Setup.ReplaceAtomically(previous, exe)) return;
            TryDelete(aside);
            if (File.Exists(exe)) File.Move(exe, aside);
            File.Move(previous, exe);
        }

        /// <summary>Main calls this once it is the only instance. If an update was never confirmed and this is
        /// at least the third start since, with nobody watching, the previous version is put back. True if so:
        /// the caller then lets go of its lock and starts the installed exe.</summary>
        public static bool UndoIfStuck()
        {
            try { return UndoIfStuck(UpdaterContext.Default()); }
            catch (Exception) { return false; }
        }

        internal static bool UndoIfStuck(UpdaterContext c)
        {
            if (!SamePath(c.Setup.SourceExe, c.Setup.InstalledExe) || !File.Exists(c.StateFile) || !File.Exists(c.PreviousExe)) return false;
            File.AppendAllText(c.StateFile, ".");
            string state = File.ReadAllText(c.StateFile);
            if (state.Length - state.TrimEnd('.').Length < 3) return false;
            PutBack(c.PreviousExe, c.Setup.InstalledExe);
            File.WriteAllText(c.RolledBackFile, "1");
            TryDelete(c.StateFile);
            return true;
        }

        /// <summary>Main calls this first, before anything else, and exits if it returns true.</summary>
        public static bool RunWatchdogIfRequested(string[] args)
        {
            if (args == null || args.Length != 4 || args[0] != WatchFlag) return false;
            try
            {
                string self = Assembly.GetExecutingAssembly().Location;
                int pid, seconds;
                if (string.Equals(Path.GetFileName(self), "Citadel.previous.exe", StringComparison.OrdinalIgnoreCase)
                    && int.TryParse(args[1], out pid) && int.TryParse(args[3], out seconds))
                    Watch(Path.GetDirectoryName(self), self, pid, args[2], Math.Max(1, Math.Min(seconds, 600)));
            }
            // Nothing useful can be shown or logged here; the files are left for the next start.
            catch (Exception) { }
            return true;
        }

        static void Watch(string dir, string previous, int oldPid, string sha256, int seconds)
        {
            var c = new UpdaterContext { Setup = new SetupContext { InstallDir = dir } };
            try { using (Process old = Process.GetProcessById(oldPid)) old.WaitForExit(60000); }
            catch (ArgumentException) { }          // already gone
            catch (InvalidOperationException) { }

            Process child = null;
            try
            {
                using (var held = new FileStream(c.Setup.InstalledExe, FileMode.Open, FileAccess.Read, FileShare.Read))
                {
                    if (string.Equals(Sha256(held), sha256, StringComparison.OrdinalIgnoreCase))
                        child = Process.Start(new ProcessStartInfo(c.Setup.InstalledExe) { UseShellExecute = false, WorkingDirectory = dir });
                }
            }
            catch (IOException) { }
            catch (UnauthorizedAccessException) { }
            catch (System.ComponentModel.Win32Exception) { }   // not a runnable program

            if (child != null)
                using (child)
                {
                    var clock = Stopwatch.StartNew();
                    while (clock.Elapsed.TotalSeconds < seconds)
                    {
                        if (!File.Exists(c.StateFile)) return;          // confirmed
                        if (!child.WaitForExit(200)) continue;
                        // 0: the user had already started the new version, and that one is about to confirm.
                        if (child.ExitCode != 0) break;
                        Thread.Sleep(200);
                    }
                    if (!File.Exists(c.StateFile)) return;
                    if (!child.HasExited)
                    {
                        try { child.Kill(); child.WaitForExit(10000); } // only the process started above
                        catch (InvalidOperationException) { }
                        catch (System.ComponentModel.Win32Exception) { }
                    }
                }
            RollBack(c, previous);
        }

        static void RollBack(UpdaterContext c, string previous)
        {
            string exe = c.Setup.InstalledExe;
            for (int attempt = 0; attempt < 50; attempt++)
            {
                if (!File.Exists(previous)) break;
                try { PutBack(previous, exe); }
                catch (IOException) { Thread.Sleep(200); }
                catch (UnauthorizedAccessException) { Thread.Sleep(200); }
            }
            if (File.Exists(previous) || !File.Exists(exe)) return;   // UndoIfStuck tries again later
            File.WriteAllText(c.RolledBackFile, "1");
            TryDelete(c.StateFile);
            using (Process.Start(new ProcessStartInfo(exe) { UseShellExecute = false, WorkingDirectory = c.Setup.InstallDir })) { }
        }

        /// <summary>Main calls this once the window or tray icon is up. It confirms a fresh update, tidies
        /// up and corrects the version shown in Installed apps. Returns true if the last update failed to
        /// start and was undone, so the user can be told. Never throws.</summary>
        public static bool ConfirmStarted()
        {
            try { return ConfirmStarted(UpdaterContext.Default()); }
            catch (Exception) { return false; }
        }

        internal static bool ConfirmStarted(UpdaterContext c)
        {
            if (!SamePath(c.Setup.SourceExe, c.Setup.InstalledExe)) return false;
            bool rolledBack = File.Exists(c.RolledBackFile);
            TryDelete(c.StateFile);
            TryDelete(c.RolledBackFile);
            TryDelete(c.PreviousExe);      // fails while the watchdog is still exiting; removed next start
            TryDelete(c.FailedExe);
            TryDelete(c.Download);
            Setup.CleanOld(c.Setup.InstalledExe);
            using (RegistryKey k = c.Setup.Registry.OpenSubKey(c.Setup.UninstallKey, true))
                if (k != null)
                {
                    k.SetValue("DisplayVersion", c.CurrentVersion);
                    k.SetValue("EstimatedSize", (int)(new FileInfo(c.Setup.InstalledExe).Length / 1024), RegistryValueKind.DWord);
                }
            return rolledBack;
        }

        // ================================================================ helpers

        static bool SamePath(string a, string b)
        { return string.Equals(Path.GetFullPath(a), Path.GetFullPath(b), StringComparison.OrdinalIgnoreCase); }

        static string Hex(byte[] bytes) { return BitConverter.ToString(bytes).Replace("-", ""); }

        static string Sha256(Stream s)
        {
            using (var sha = SHA256.Create()) return Hex(sha.ComputeHash(s));
        }

        static void TryDelete(string path)
        {
            try { File.Delete(path); }
            catch (IOException) { }
            catch (UnauthorizedAccessException) { }
        }
    }
}
