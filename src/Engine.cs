using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net.NetworkInformation;
using System.Security.Principal;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Win32;

namespace Citadel
{
    public sealed class DriveManager : IDriveManager
    {
        readonly Dictionary<string, Drive> _drives = new Dictionary<string, Drive>();
        readonly HashSet<char> _claimed = new HashSet<char>();
        readonly HashSet<string> _names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        readonly ExplorerWatch _watch;
        readonly Task _startupClean;
        volatile AppSettings _settings;
        volatile bool _disposed;

        public event Action<string, DriveStatus> StatusChanged;

        public DriveManager(AppSettings settings)
        {
            _settings = settings ?? new AppSettings();
            KillJob.NoCrashDumps();
            // Every drive keeps two pool threads for good, and on a busy PC .NET adds new ones only slowly. Without
            // spares the encrypted FTPS relay could be left waiting for one until its connection timed out.
            int workers, io; System.Threading.ThreadPool.GetMinThreads(out workers, out io);
            System.Threading.ThreadPool.SetMinThreads(Math.Max(workers, 64), Math.Max(io, 32));
            // Leftovers of a crash. Every connect waits for this.
            _startupClean = Task.Run(() => { try { Holding.CleanAll(); } catch (Exception) { } });
            // The same crash can leave dead drives in Explorer. Letters that are free cannot be anyone's live drive, and
            // those of remembered network drives are not in the list.
            EngineTools.Forget(Task.Run(async () =>
            {
                await _startupClean.ConfigureAwait(false);
                ExplorerWatch.ForgetName(null);
                foreach (string l in FreeDriveLetters()) if (!_disposed) ExplorerWatch.DriveRemoved(l + "\\");
            }));
            _watch = new ExplorerWatch(() => All().Any(d => d.State == DriveState.Connected), () => _settings.LiveRefreshSeconds,
                paths => { foreach (var d in All()) d.FoldersOpen(paths); });
            NetworkChange.NetworkAddressChanged += OnNetwork;
            SystemEvents.PowerModeChanged += OnPower;
        }
        void OnNetwork(object s, EventArgs e) { foreach (var d in All()) d.Wake(); }
        void OnPower(object s, PowerModeChangedEventArgs e) { if (e.Mode == PowerModes.Resume) foreach (var d in All()) d.Wake(); }

        List<Drive> All() { lock (_drives) return _drives.Values.ToList(); }
        Drive Of(string id) { lock (_drives) { Drive d; if (!_drives.TryGetValue(id, out d)) _drives[id] = d = new Drive(this, id); return d; } }
        internal int LiveSeconds { get { return Math.Max(1, _settings.LiveRefreshSeconds); } }
        internal Task StartupClean { get { return _startupClean; } }
        internal void Raise(string id, DriveStatus s)
        {
            var h = StatusChanged; if (h == null) return;
            foreach (Action<string, DriveStatus> f in h.GetInvocationList()) try { f(id, s); } catch (Exception) { }
        }

        public DriveStatus GetStatus(string serverId)
        { Drive d; lock (_drives) _drives.TryGetValue(serverId, out d); return d != null ? d.Status : new DriveStatus { State = DriveState.Disconnected }; }

        public Task ConnectAsync(ServerConfig cfg)
        { return _disposed || cfg == null ? Task.FromResult(0) : Of(cfg.Id).Connect(cfg); }
        public Task DisconnectAsync(string serverId)
        { Drive d; lock (_drives) _drives.TryGetValue(serverId, out d); return d == null ? Task.FromResult(0) : d.Disconnect(); }
        public Task SetLimitsAsync(string serverId, long down, long up)
        { Drive d; lock (_drives) _drives.TryGetValue(serverId, out d); return d == null ? Task.FromResult(0) : d.SetLimits(down, up); }
        public Task RefreshAsync(string serverId)
        { Drive d; lock (_drives) _drives.TryGetValue(serverId, out d); return d == null ? Task.FromResult(0) : d.Refresh(); }
        public void ApplySettings(AppSettings settings) { if (settings != null) _settings = settings; }

        public void DeleteCache(string serverId)
        {
            Drive d; lock (_drives) _drives.TryGetValue(serverId, out d);
            if (d != null && d.Running) return;
            try { Holding.DeleteAll(Paths.CacheDir(serverId)); File.Delete(Paths.HostKeyFile(serverId)); } catch (Exception) { }
            if (d != null) d.Forgotten();
        }

        public List<string> FreeDriveLetters()
        {
            var taken = new HashSet<char>();
            lock (_claimed) taken.UnionWith(_claimed);
            // Mapped drives that are remembered but not connected at the moment still own their letter.
            try { using (var k = Registry.CurrentUser.OpenSubKey("Network")) if (k != null) foreach (string n in k.GetSubKeyNames()) if (n.Length == 1) taken.Add(char.ToUpperInvariant(n[0])); }
            catch (Exception) { }
            var r = new List<string>();
            for (char c = 'Z'; c >= 'D'; c--) if (!taken.Contains(c) && !EngineTools.LetterExists(c)) r.Add(c + ":");
            return r;
        }
        internal char Claim(string wanted)
        {
            lock (_claimed)
            {
                if (!string.IsNullOrEmpty(wanted))
                {
                    char w = char.ToUpperInvariant(wanted[0]);
                    if (w < 'D' || w > 'Z') throw new EngineFault(Fault.Config, "That drive letter cannot be used. Pick another one.");
                    if (_claimed.Contains(w) || EngineTools.LetterExists(w))
                        throw new EngineFault(Fault.Letter, "Drive letter " + w + ": is already in use. Pick another one, or free it and connect again.");
                    _claimed.Add(w); return w;
                }
                var free = FreeDriveLetters();
                if (free.Count == 0) throw new EngineFault(Fault.Letter, "There is no free drive letter on this PC.");
                _claimed.Add(free[0][0]); return free[0][0];
            }
        }
        internal void Release(char c) { lock (_claimed) _claimed.Remove(c); }
        internal string ClaimName(string name)
        {
            string n = Regex.Replace(name ?? "", @"[^\w \-.()]", "_").Trim(' ', '.');
            if (n.Length > 40) n = n.Substring(0, 40).Trim();
            if (n == "") n = "Drive";
            lock (_names)
            {
                string t = n; for (int i = 2; !_names.Add(t); i++) t = n + " " + i;
                return t;
            }
        }
        internal void ReleaseName(string n) { lock (_names) _names.Remove(n); }

        public async Task<TestResult> TestAsync(ServerConfig cfg)
        {
            var r = new TestResult();
            try
            {
                using (var limit = new CancellationTokenSource(45000))
                {
                    var p = new Plan(cfg.Clone(), "test-" + EngineTools.RandomHex(6));
                    try
                    {
                        await p.Prepare(limit.Token, r).ConfigureAwait(false);
                        await p.TryLogin(limit.Token).ConfigureAwait(false);
                        r.Ok = true; r.Message = "Connected successfully.";
                    }
                    finally { p.Dispose(); }
                }
            }
            catch (EngineFault f) { r.Message = f.Message; }
            catch (OperationCanceledException) { r.Message = "The server did not answer in time."; }
            catch (Exception) { r.Message = "The connection could not be tested."; }
            return r;
        }

        public void Dispose()
        {
            if (_disposed) return;
            _disposed = true;
            NetworkChange.NetworkAddressChanged -= OnNetwork;
            SystemEvents.PowerModeChanged -= OnPower;
            _watch.Dispose();
            try { Task.WaitAll(All().Select(d => d.Disconnect()).Concat(new[] { _startupClean }).ToArray(), 15000); } catch (AggregateException) { }
        }
    }

    /// <summary>Turns a saved server into verified connection settings for rclone.</summary>
    sealed class Plan : IDisposable
    {
        public readonly ServerConfig C;
        public readonly Dictionary<string, string> Settings = new Dictionary<string, string>();
        public FtpsRelay Relay;
        public double Rtt = 50;
        readonly string _pinFile;
        public Plan(ServerConfig c, string pinName) { C = c; _pinFile = Paths.HostKeyFile(pinName); }

        public async Task Prepare(CancellationToken tok, TestResult r)
        {
            if (string.IsNullOrWhiteSpace(C.Host)) throw new EngineFault(Fault.Config, "Enter the server's address.");
            if (C.Port < 1 || C.Port > 65535) throw new EngineFault(Fault.Config, "The port number is not valid.");
            if (!File.Exists(Paths.EngineExe)) throw new EngineFault(Fault.Config, "Part of Citadel is missing. Reinstall it.");
            Settings.Clear();
            Settings["host"] = C.Host.Trim().Trim('[', ']'); Settings["port"] = C.Port.ToString(); Settings["user"] = C.User ?? "";
            if (C.Protocol == Protocol.Sftp) await PrepareSftp(tok, r).ConfigureAwait(false);
            else await PrepareFtps(tok, r).ConfigureAwait(false);
            if (string.IsNullOrEmpty(C.User)) throw new EngineFault(Fault.Config, "Enter the user name.");
        }

        async Task PrepareSftp(CancellationToken tok, TestResult r)
        {
            string banner = await HostKeys.Banner(C.Host, C.Port, tok, x => Rtt = x).ConfigureAwait(false);
            C.ServerBanner = banner; if (r != null) r.ServerBanner = banner;
            var pinned = HostKeys.Parse(C.PinnedHostKeys);
            if (!string.IsNullOrWhiteSpace(C.PinnedHostKeys) && pinned.Count == 0) throw new EngineFault(Fault.HostKey, "The saved identity of this server is damaged. Open Edit, test the connection and trust the server again.");
            if (r != null)
            {
                var now = await HostKeys.Scan(C.Host, C.Port, tok).ConfigureAwait(false);
                r.HostKeys = HostKeys.Format(now, C.Host, C.Port); r.Fingerprint = HostKeys.Fingerprint(now);
                if (pinned.Count > 0 && HostKeys.Changed(pinned, now)) { r.HostKeyChanged = true; throw EngineErrors.Describe(Fault.HostKey, "", C); }
            }
            // Nothing goes to a server the user has not confirmed, not even the user name.
            if (pinned.Count == 0) throw new EngineFault(Fault.HostKey, r != null
                ? "This is a new server. Check its fingerprint and confirm that you trust it; nothing has been sent to it yet."
                : "You have not confirmed this server's identity yet. Open Edit, test the connection and trust the server.");
            Holding.CreatePrivate(Path.GetDirectoryName(_pinFile));
            File.WriteAllText(_pinFile, HostKeys.Format(pinned, C.Host, C.Port), new UTF8Encoding(false));
            Settings["type"] = "sftp";
            Settings["known_hosts_file"] = _pinFile;
            Settings["host_key_algorithms"] = HostKeys.Algorithms(pinned);
            Settings["ciphers"] = HostKeys.Ciphers; Settings["key_exchange"] = HostKeys.Kex; Settings["macs"] = HostKeys.Macs;
            Settings["shell_type"] = "none"; Settings["disable_hashcheck"] = "true"; Settings["idle_timeout"] = "5m";
            // chunk_size stays at the protocol's guaranteed 32 KiB. Windows' OpenSSH 9.5 answers larger reads short, and
            // rclone 1.69 then fills files with wrong data (measured at 128, 252 and 255 KiB). Bigger gained no speed.
            if (C.Auth == AuthKind.KeyFile)
            {
                string first;
                try { using (var s = new StreamReader(C.KeyFile)) first = s.ReadLine() ?? ""; }
                catch (Exception) { throw new EngineFault(Fault.Key, "The key file could not be read. Check that it still exists and that you may open it."); }
                if (first.StartsWith("PuTTY-User-Key-File", StringComparison.Ordinal))
                    throw new EngineFault(Fault.Key, "This is a PuTTY key (.ppk), which is not supported. In PuTTYgen, use Conversions > Export OpenSSH key and pick the new file.");
                if (first.StartsWith("ssh-", StringComparison.Ordinal) || first.StartsWith("ecdsa-", StringComparison.Ordinal))
                    throw new EngineFault(Fault.Key, "This is the public half of the key. Pick the private key file, usually the one without .pub.");
                Settings["key_file"] = C.KeyFile;
                if (!string.IsNullOrEmpty(C.KeyPassphrase)) Settings["key_file_pass"] = await EngineTools.Obscure(C.KeyPassphrase, tok).ConfigureAwait(false);
            }
            else
            {
                if (string.IsNullOrEmpty(C.Password)) throw new EngineFault(Fault.Config, "Enter the password.");
                Settings["pass"] = await EngineTools.Obscure(C.Password, tok).ConfigureAwait(false);
            }
        }

        async Task PrepareFtps(CancellationToken tok, TestResult r)
        {
            var now = await Certs.Fetch(C, tok, x => Rtt = x).ConfigureAwait(false);
            if (r != null) { r.CertificatePem = now.Pem; r.CertificateFingerprint = now.Fingerprint; }
            byte[] pin = Certs.FromPem(C.PinnedCertificate);
            bool trusted = now.Errors == System.Net.Security.SslPolicyErrors.None;
            if (!string.IsNullOrWhiteSpace(C.PinnedCertificate) && !Certs.Same(pin, now.Raw))
            {
                if (r != null) { r.CertificateChanged = true; r.CertificateUntrusted = !trusted; }
                throw CertificateChanged();
            }
            if (pin != null && !C.AllowUntrustedCertificate && !trusted) pin = null;
            if (pin == null && !trusted)
            {
                if (r != null) r.CertificateUntrusted = true;
                throw new EngineFault(Fault.Certificate, (now.Errors & System.Net.Security.SslPolicyErrors.RemoteCertificateNameMismatch) != 0
                    ? "The server's certificate was issued for a different name. Citadel did not log in. If you know this server, compare the fingerprint and choose to trust it."
                    : "The server's certificate is not one Windows trusts. Citadel did not log in. If you know this server, compare the fingerprint and choose to trust it.");
            }
            Relay = new FtpsRelay(C, pin, now.Tls12);
            Settings["host"] = "127.0.0.1"; Settings["port"] = Relay.Port.ToString();
            Settings["tls"] = "true"; Settings["no_check_certificate"] = "true"; // for the loopback hop only; the relay does the real check
            Settings["type"] = "ftp"; Settings["idle_timeout"] = "5m"; Settings["close_timeout"] = "5s"; Settings["shut_timeout"] = "20s";
            Settings["pass"] = await EngineTools.Obscure(C.Password ?? "", tok).ConfigureAwait(false);
            if (Settings["pass"] == "") throw new EngineFault(Fault.Config, "Enter the password.");
        }
        public static EngineFault CertificateChanged()
        { return new EngineFault(Fault.Certificate, "The server's certificate has changed since you trusted it. Citadel did not log in. If you were not expecting this, contact the server's owner before going on."); }

        /// <summary>What is known about a failure, best source first.</summary>
        public EngineFault Explain(string stderr)
        {
            if (Relay != null && Relay.CertificateMismatch) return Certs.FromPem(C.PinnedCertificate) != null ? CertificateChanged() : EngineErrors.Describe(Fault.Certificate, "", C);
            var k = EngineErrors.Classify(stderr);
            if (Relay != null && Relay.LastFault != null && (k == Fault.None || k == Fault.Network)) return Relay.LastFault;
            return EngineErrors.Describe(k, stderr, C);
        }

        public Dictionary<string, string> Environment()
        {
            var e = new Dictionary<string, string>();
            foreach (var kv in Settings) if (kv.Value != "") e["RCLONE_CONFIG_SRV_" + kv.Key.ToUpperInvariant()] = kv.Value;
            // Through an alias, so that the folder name is not on the command line.
            e["RCLONE_CONFIG_DRIVE_TYPE"] = "alias"; e["RCLONE_CONFIG_DRIVE_REMOTE"] = "srv:" + (C.RemotePath ?? "").Trim();
            e["RCLONE_LOG_LEVEL"] = "ERROR"; e["RCLONE_USE_JSON_LOG"] = "false";
            e["RCLONE_CONTIMEOUT"] = "10s";
            // rclone's timeout also runs while a connection lies unused in its pool, and for FTP it then hands out the
            // dead ones: every use after 25 idle seconds failed. So for FTPS the relay watches for silence instead.
            e["RCLONE_TIMEOUT"] = Relay != null ? "24h" : "25s";
            return e;
        }

        public async Task TryLogin(CancellationToken tok)
        {
            var env = Environment();
            env["RCLONE_RETRIES"] = "1"; env["RCLONE_LOW_LEVEL_RETRIES"] = "1"; env["RCLONE_MAX_DEPTH"] = "1";
            using (var p = new Child(Paths.EngineExe, "--config \"\" lsf drive:", env, pid => { if (Relay != null) Relay.Allow(pid); }))
            {
                if (!await p.WaitExit(30000, tok).ConfigureAwait(false)) throw EngineErrors.Describe(Fault.Network, "timeout", C);
                if (p.P.ExitCode == 0) return;
                var f = Explain(p.Errors);
                if (f.Kind == Fault.Unknown && (p.P.ExitCode == 3 || Regex.IsMatch(p.Errors, "directory not found|no such file|does not exist|permission denied|is a file", RegexOptions.IgnoreCase))) f = EngineErrors.Describe(Fault.Path, "", C);
                throw f;
            }
        }
        public void Dispose()
        {
            if (Relay != null) Relay.Dispose();
            try { File.Delete(_pinFile); } catch (Exception) { }
            Settings.Clear();
        }
    }

    /// <summary>One server. A single runner task owns the mount from connect to disconnect, so operations
    /// can never overlap; cancelling its token is how Disconnect always wins.</summary>
    sealed class Drive
    {
        readonly DriveManager _m; readonly string _id;
        readonly object _lock = new object();
        readonly SemaphoreSlim _wake = new SemaphoreSlim(0, 1);
        CancellationTokenSource _cts; Task _run = Task.FromResult(0);
        volatile DriveStatus _status = new DriveStatus { State = DriveState.Disconnected };
        volatile Mount _mount;
        long _down, _up; int _waiting;

        public Drive(DriveManager m, string id) { _m = m; _id = id; }
        public DriveStatus Status { get { return _status; } }
        public DriveState State { get { return _status.State; } }
        public bool Running { get { lock (_lock) return !_run.IsCompleted; } }
        public void Forgotten() { _waiting = 0; if (!Running) Set(DriveState.Disconnected, ""); }

        void Set(DriveState s, string msg, string letter = "") { Publish(new DriveStatus { State = s, Message = msg, DriveLetter = letter, PendingUploads = _waiting }); }
        void Publish(DriveStatus n)
        {
            lock (_status_lock)
            {
                var o = _status;
                if (o.State == n.State && o.Message == n.Message && o.DriveLetter == n.DriveLetter && o.PendingUploads == n.PendingUploads && o.FailedUploads == n.FailedUploads
                    && Math.Abs(o.DownloadBytesPerSec - n.DownloadBytesPerSec) < 1 && Math.Abs(o.UploadBytesPerSec - n.UploadBytesPerSec) < 1 && o.ActiveFiles.SequenceEqual(n.ActiveFiles)) return;
                _status = n;
            }
            _m.Raise(_id, n);
        }
        readonly object _status_lock = new object();

        public Task Connect(ServerConfig cfg)
        {
            var settled = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
            lock (_lock)
            {
                if (_cts != null) _cts.Cancel();
                var cts = _cts = new CancellationTokenSource();
                Interlocked.Exchange(ref _down, cfg.DownloadLimit); Interlocked.Exchange(ref _up, cfg.UploadLimit);
                var before = _run;
                _run = Task.Run(async () =>
                {
                    try { await before.ConfigureAwait(false); } catch (Exception) { }
                    try { if (!cts.IsCancellationRequested) await Run(cfg, settled, cts.Token).ConfigureAwait(false); }
                    catch (OperationCanceledException) { }
                    catch (EngineFault f) { Set(DriveState.Error, f.Message); }
                    catch (Exception) { Set(DriveState.Error, "Something went wrong while connecting. Try again."); }
                    finally { settled.TrySetResult(true); }
                });
            }
            return settled.Task;
        }

        public Task Disconnect()
        {
            Task run; CancellationTokenSource mine;
            lock (_lock) { run = _run; mine = _cts; if (mine != null) mine.Cancel(); }
            if (!run.IsCompleted) Set(DriveState.Disconnecting, "Disconnecting\u2026", _status.DriveLetter);
            return Task.Run(async () =>
            {
                try { await run.ConfigureAwait(false); } catch (Exception) { }
                lock (_lock) if (_cts != mine) return; // connected again meanwhile
                Set(DriveState.Disconnected, Waiting(""));
            });
        }
        string Waiting(string lead) { lead = Pending(lead); string r = RescueNote(_id); return r == "" ? lead : lead == "" ? r : lead + " " + r; }
        static string RescueNote(string id)
        {
            int n; try { n = Holding.RecoveredCount(id); } catch (Exception) { return ""; }
            return n == 0 ? "" : (n == 1 ? "1 file was" : n + " files were") + " cut off by a crash before reaching the server and may be incomplete. Citadel kept "
                + (n == 1 ? "it" : "them") + " in " + Holding.RecoveredFolder(id) + " so you can check and copy " + (n == 1 ? "it" : "them") + " yourself.";
        }
        string Pending(string lead)
        {
            if (_waiting == 0) return lead;
            return (lead == "" ? "" : lead + " ") + (_waiting == 1 ? "1 changed file is waiting to upload and will continue when you reconnect." : _waiting + " changed files are waiting to upload and will continue when you reconnect.");
        }

        /// <summary>Network came or went, or the PC woke up: check now instead of waiting.</summary>
        public void Wake() { var m = _mount; if (m != null) m.Suspect(true); try { _wake.Release(); } catch (SemaphoreFullException) { } }

        public async Task SetLimits(long down, long up)
        {
            Interlocked.Exchange(ref _down, down); Interlocked.Exchange(ref _up, up);
            var m = _mount; if (m != null) await m.ApplyLimits(down, up).ConfigureAwait(false);
        }
        public async Task Refresh() { var m = _mount; if (m != null) await m.Refresh().ConfigureAwait(false); }
        public void FoldersOpen(List<string> paths) { var m = _mount; if (m != null && _status.State == DriveState.Connected) m.FoldersOpen(paths, _m.LiveSeconds); }

        async Task Run(ServerConfig cfg, TaskCompletionSource<bool> settled, CancellationToken tok)
        {
            Set(DriveState.Connecting, "Connecting\u2026");
            await _m.StartupClean.ConfigureAwait(false);
            int failures = 0; bool fewer = false, everWorked = false; string letter = cfg.DriveLetter;
            char claimed = '\0'; string name = _m.ClaimName(cfg.Name == "" ? cfg.Host : cfg.Name);
            try
            {
                while (true)
                {
                    tok.ThrowIfCancellationRequested();
                    EngineFault why;
                    var c = cfg.Clone();
                    var plan = new Plan(c, _id); Mount mount = null;
                    var up = Stopwatch.StartNew(); bool mounted = false;
                    try
                    {
                        await plan.Prepare(tok, null).ConfigureAwait(false);
                        cfg.ServerBanner = c.ServerBanner;
                        if (claimed == '\0') { claimed = _m.Claim(letter); }
                        else if (EngineTools.LetterExists(claimed)) throw new EngineFault(Fault.Letter, "Drive letter " + claimed + ": was taken by something else while the server was away. Pick another one.");
                        // One login attempt, before anything else: the drive's own start-up would try a refused password
                        // three times, and servers lock accounts for that.
                        await plan.TryLogin(tok).ConfigureAwait(false);
                        mount = new Mount(plan, claimed, name, fewer, Interlocked.Read(ref _down), Interlocked.Read(ref _up));
                        await mount.Start(tok).ConfigureAwait(false);
                        _mount = mount; mounted = everWorked = true; up.Restart();
                        await mount.ApplyLimits(Interlocked.Read(ref _down), Interlocked.Read(ref _up)).ConfigureAwait(false);
                        string old = await Task.Run(() => OldNote(c)).ConfigureAwait(false);
                        why = await mount.Watch(s => { s.Message = s.FailedUploads > 0 ? (s.FailedUploads == 1 ? "1 file could not be uploaded yet. Citadel keeps trying." : s.FailedUploads + " files could not be uploaded yet. Citadel keeps trying.") : "Connected" + old; Publish(s); settled.TrySetResult(true); }, tok).ConfigureAwait(false);
                    }
                    catch (EngineFault f) { why = f; }
                    catch (IOException) { why = new EngineFault(Fault.Config, "Citadel could not prepare its private holding folder, so it did not connect."); }
                    catch (UnauthorizedAccessException) { why = new EngineFault(Fault.Config, "Citadel could not prepare its private holding folder, so it did not connect."); }
                    finally
                    {
                        _mount = null;
                        if (mount != null)
                        {
                            if (mounted && !tok.IsCancellationRequested) Set(DriveState.Offline, "Connection lost. Closing the drive safely\u2026");
                            await mount.Stop().ConfigureAwait(false);
                        }
                        plan.Dispose();
                        try { _waiting = Holding.Clean(_id); } catch (Exception) { }
                    }
                    tok.ThrowIfCancellationRequested();
                    if (!why.Transient || (why.Kind == Fault.Protocol && !everWorked)) throw new EngineFault(why.Kind, Waiting(why.Message));
                    if (why.Kind == Fault.Busy) fewer = true;
                    failures = mounted && up.Elapsed.TotalSeconds > 30 ? 0 : failures + 1;
                    if (why.Kind == Fault.Unknown && failures > 5) throw why;
                    Set(DriveState.Offline, Waiting(why.Message + " Citadel will reconnect by itself."));
                    settled.TrySetResult(true);
                    // Back off, but look for the server cheaply in between and go as soon as it answers.
                    int[] waits = { 1, 2, 3, 4, 5, 5, 5, 5, 8, 10, 15, 30, 60 }; int wait = waits[Math.Min(failures, waits.Length - 1)];
                    while (_wake.Wait(0)) { }
                    do await _wake.WaitAsync(wait * 1000, tok).ConfigureAwait(false);
                    while (!await EngineTools.Reachable(cfg.Host, cfg.Port, 6000, tok).ConfigureAwait(false));
                    Set(DriveState.Connecting, "Reconnecting\u2026");
                }
            }
            finally
            {
                if (claimed != '\0') _m.Release(claimed);
                _m.ReleaseName(name);
            }
        }
        /// <summary>Files made for this server under a previous address, user or folder are never sent to the new one.</summary>
        static string OldNote(ServerConfig c)
        {
            try { if (Holding.HasOthers(c)) return ". Some files changed under this server's previous settings were never uploaded; put the old settings back to finish them."; string r = RescueNote(c.Id); return r == "" ? "" : ". " + r; }
            catch (Exception) { return ""; }
        }
    }

    /// <summary>One running rclone process.</summary>
    sealed class Mount
    {
        readonly Plan _p; readonly char _letter; readonly string _name; readonly bool _fewer; readonly long _down, _up;
        Child _child; RenameGuard _renames; RcClient _rc; string _holding, _fs = "";
        volatile bool _suspect, _woke; volatile EngineFault _fatal, _lastFault; volatile bool _stopping;

        public Mount(Plan p, char letter, string name, bool fewer, long down, long up)
        { _p = p; _letter = letter; _name = name; _fewer = fewer; _down = down; _up = up; }

        string Root { get { return _letter + ":\\"; } }
        static string Rate(long b) { return b <= 0 ? "off" : b + "B"; }

        public async Task Start(CancellationToken tok)
        {
            string leaf = Holding.LeafName(_p.Settings);
            for (int attempt = 0; ; attempt++)
            {
                await Task.Run(() => { _holding = Holding.Prepare(_p.C); Holding.Rescue(_p.C.Id); Holding.Adopt(_p.C.Id, _holding, leaf); }).ConfigureAwait(false);
                await Launch(_holding, tok).ConfigureAwait(false);
                var v = await _rc.Call("vfs/stats", null, 5000, tok).ConfigureAwait(false);
                object dc; string path = v != null && v.TryGetValue("diskCache", out dc) ? EngineTools.S(dc as Dictionary<string, object>, "path") : "";
                _fs = EngineTools.S(v, "fs");
                string real = Regex.Match(path, @"\\vfs\\(srv\{[^\\]*\})").Groups[1].Value;
                if (real == "" || real == leaf) break;
                // rclone chose another folder name than expected: move waiting uploads there and start once more.
                if (attempt > 0) throw new EngineFault(Fault.Unknown, "The connection could not be set up.");
                leaf = real; await Stop().ConfigureAwait(false); _stopping = false;
            }
            // The drive itself would show a missing folder as an empty one.
            string error = "";
            var root = await _rc.Call("operations/list", new Dictionary<string, object> { { "fs", _fs }, { "remote", "" }, { "opt", new Dictionary<string, object> { { "noMimeType", true }, { "noModTime", true } } } }, 60000, tok, x => error = x).ConfigureAwait(false);
            if (root == null)
            {
                tok.ThrowIfCancellationRequested();
                if (error == "") throw EngineErrors.Describe(Fault.Network, "timeout", _p.C);
                throw EngineErrors.Classify(error) == Fault.None ? EngineErrors.Describe(Fault.Path, "", _p.C) : _p.Explain(error);
            }
            _child.ForgetErrors();
            await Task.Run(() => Holding.PruneFolders(_holding)).ConfigureAwait(false); // rclone starts by creating the server folder's name
            if (!_p.C.ReadOnly) _renames = new RenameGuard(Root, _rc, _fs, Reload);
            ExplorerWatch.DriveAdded(Root); _live = true;
        }

        async Task Launch(string holding, CancellationToken tok)
        {
            _rc = new RcClient(EngineTools.FreePort());
            var e = _p.Environment();
            bool ftp = _p.C.Protocol != Protocol.Sftp, far = _p.Rtt >= 15;
            e["RCLONE_RC"] = "true"; e["RCLONE_RC_ADDR"] = "127.0.0.1:" + _rc.Port; e["RCLONE_RC_USER"] = _rc.User; e["RCLONE_RC_PASS"] = _rc.Pass;
            e["RCLONE_NETWORK_MODE"] = "true"; e["RCLONE_VOLNAME"] = @"\\Citadel\" + _name;
            e["RCLONE_CACHE_DIR"] = holding; e["RCLONE_VFS_CACHE_MODE"] = "writes";
            e["RCLONE_VFS_WRITE_BACK"] = "500ms"; e["RCLONE_VFS_CACHE_MAX_AGE"] = "1s"; e["RCLONE_VFS_CACHE_POLL_INTERVAL"] = "1s";
            e["RCLONE_VFS_FAST_FINGERPRINT"] = "true"; e["RCLONE_NO_CHECKSUM"] = "true";
            // Listing a folder takes about five round trips. At 200 ms that is over a second each, and Windows goes through
            // every folder one by one before it copies a tree, then again while copying. Folders open in Explorer are
            // refreshed live either way (FoldersOpen).
            e["RCLONE_DIR_CACHE_TIME"] = far ? "60s" : "5s"; e["RCLONE_POLL_INTERVAL"] = "0"; e["RCLONE_ATTR_TIMEOUT"] = "1s";
            e["RCLONE_TRANSFERS"] = _fewer ? "1" : ftp ? "4" : "8"; e["RCLONE_CHECKERS"] = "4";
            e["RCLONE_LOW_LEVEL_RETRIES"] = "3";
            // Windows sends several reads at once and on a busy PC they arrive out of order. With rclone's usual 20 ms of
            // patience each such pair closed the connection and logged in again: six times slower, dozens of logins.
            e["RCLONE_VFS_READ_WAIT"] = "200ms";
            if (far && !_fewer) { e["RCLONE_VFS_READ_CHUNK_STREAMS"] = ftp ? "3" : "4"; e["RCLONE_VFS_READ_CHUNK_SIZE"] = "16Mi"; }
            e["RCLONE_BUFFER_SIZE"] = "16Mi"; e["GOMEMLIMIT"] = "512MiB";
            e["RCLONE_DIR_PERMS"] = "0700"; e["RCLONE_FILE_PERMS"] = "0700";
            e["RCLONE_BWLIMIT"] = Rate(_up) + ":" + Rate(_down);
            if (_p.C.ReadOnly) e["RCLONE_READ_ONLY"] = "true";
            string me = WindowsIdentity.GetCurrent().User.Value;
            // Read and execute only on a read-only drive. rclone refuses deletes too late for Windows to report it.
            string rights = _p.C.ReadOnly ? "0x1200a9" : "FA";
            _child = new Child(Paths.EngineExe, "--config \"\" mount drive: " + _letter + ": -o uid=-1 -o gid=-1 -o VolumeInfoTimeout=30000 -o FileSecurity=D:P(A;;" + rights + ";;;SY)(A;;" + rights + ";;;" + me + ")", e,
                pid => { if (_p.Relay != null) _p.Relay.Allow(pid); }, null, null, OnError);
            // Being pushed off the processor by a busy program is what puts reads out of order in the first place.
            try { _child.P.PriorityClass = ProcessPriorityClass.AboveNormal; }
            catch (System.ComponentModel.Win32Exception) { } catch (InvalidOperationException) { }
            var sw = Stopwatch.StartNew();
            while (true)
            {
                await Task.Delay(50, tok).ConfigureAwait(false);
                if (_child.Exited) { await _child.WaitExit(1000).ConfigureAwait(false); throw _p.Explain(_child.Errors); }
                if (_child.SawMountReady && EngineTools.LetterExists(_letter)) return;
                if (sw.ElapsedMilliseconds > 45000) throw EngineErrors.Describe(Fault.Network, "timeout", _p.C);
            }
        }

        void OnError(string line)
        {
            if (_stopping) return;
            var k = EngineErrors.Classify(line);
            if (k != Fault.None) _lastFault = _p.Explain(line); // the sentence, not the line
            // Never keep trying a refused login: that is how accounts get locked.
            if (k == Fault.Auth || k == Fault.HostKey || k == Fault.Certificate || (k == Fault.Busy && !_live)) { if (_fatal == null) _fatal = _p.Explain(line); }
            // A working drive outlives one refused or broken extra connection: the health check decides.
            else if (k == Fault.Network || k == Fault.Busy) _suspect = true;
            // rclone 1.69 can keep a dead FTP connection for good. Then this comes back every time it is used.
            if (_p.Relay != null && line.IndexOf("use of closed network connection", StringComparison.Ordinal) >= 0)
            {
                if (_closedClock.Elapsed.TotalSeconds > 60) _closed = 0;
                _closedClock.Restart();
                if (++_closed >= (_live ? 3 : 1) && _fatal == null) _fatal = EngineErrors.Describe(Fault.Network, "", _p.C);
            }
            // Nor from a write that timed out: TLS refuses every later write on that connection with the same words.
            var m = _p.Relay == null ? Match.Empty : Regex.Match(line, @"write tcp (\S+->\S+): i/o timeout");
            if (m.Success)
            {
                if (m.Groups[1].Value == _deadWrite && _fatal == null) _fatal = EngineErrors.Describe(Fault.Network, "", _p.C);
                _deadWrite = m.Groups[1].Value;
            }
        }
        string _deadWrite = ""; int _closed; readonly Stopwatch _closedClock = Stopwatch.StartNew(); volatile bool _live;
        public void Suspect(bool woke) { _suspect = true; if (woke) _woke = true; }

        public async Task ApplyLimits(long down, long up)
        {
            for (int i = 0; i < 3 && !_stopping; i++)
                if (await _rc.Call("core/bwlimit", new Dictionary<string, object> { { "rate", Rate(up) + ":" + Rate(down) } }, 3000).ConfigureAwait(false) != null) return;
        }

        // ---- status and health ----
        // Uploads in progress: name -> bytes so far and size. Replaced every second; nothing finished stays here.
        long _lastBytes; Dictionary<string, long[]> _upSeen = new Dictionary<string, long[]>();
        readonly HashSet<int> _counted = new HashSet<int>(); // hashes, not names

        /// <summary>Runs until the mount has to end; returns why.</summary>
        public async Task<EngineFault> Watch(Action<DriveStatus> publish, CancellationToken tok)
        {
            var clock = Stopwatch.StartNew(); double last = 0, nextCheck = 30, moved = 0; Task<bool?> check = null; int bad = 0, unreachable = 0, silent = 0;
            bool failedBefore = false, pending = false; double idle = 0;
            while (true)
            {
                if (_child.Exited) { await _child.WaitExit(1000).ConfigureAwait(false); return _lastFault ?? EngineErrors.Describe(Fault.Unknown, "", _p.C); }
                if (_p.Relay != null && _p.Relay.CertificateMismatch) return _p.Explain("");
                if (_fatal != null) return _fatal;
                var stats = await _rc.Call("core/stats", null, 4000, tok).ConfigureAwait(false);
                var vfs = await _rc.Call("vfs/stats", null, 4000, tok).ConfigureAwait(false);
                tok.ThrowIfCancellationRequested();
                double now = clock.Elapsed.TotalSeconds;
                if (stats == null || vfs == null) { if (++silent >= 5) return EngineErrors.Describe(Fault.Unknown, "", _p.C); }
                else
                {
                    silent = 0;
                    var s = await Measure(stats, vfs, Math.Max(0.2, now - last), last == 0, tok).ConfigureAwait(false);
                    last = now;
                    if (s.DownloadBytesPerSec + s.UploadBytesPerSec > 0) moved = now;
                    pending = s.PendingUploads > 0;
                    if (_renames != null) _renames.Tick(pending || s.UploadBytesPerSec > 0, tok);
                    failedBefore |= s.FailedUploads > 0;
                    publish(s);
                    if (s.PendingUploads > 0 || s.ActiveFiles.Count > 0) idle = now;
                    else if (now - idle > 4) { idle = now; await Task.Run(() => Holding.PruneFolders(_holding)).ConfigureAwait(false); }
                }
                // Health: one tiny question over the live connection, which also keeps it warm. Extra
                // connections are only made when that fails, so servers do not see port knocking.
                if (check == null && (now >= nextCheck || _suspect)) { bool woke = _woke; _suspect = _woke = false; check = Check(woke ? 6000 : 15000, tok); }
                if (check != null && check.IsCompleted)
                {
                    bool? alive = await check.ConfigureAwait(false); check = null;
                    if (alive == true || clock.Elapsed.TotalSeconds - moved < 5)
                    {
                        bad = unreachable = 0; nextCheck = now + (_p.Relay != null ? 30 : 10); // SFTP connections last 25 s unused: do not log in again each time
                        if (failedBefore) { failedBefore = false; await RetryUploads(tok).ConfigureAwait(false); }
                    }
                    else
                    {
                        nextCheck = now + 3;
                        if (alive == null) { if (++unreachable >= 2) return EngineErrors.Describe(Fault.Network, "", _p.C); }
                        else { unreachable = 0; if (++bad >= 3) return EngineErrors.Describe(Fault.Network, "", _p.C); }
                    }
                }
                await Task.Delay(pending ? 400 : 1000, tok).ConfigureAwait(false); // say promptly when an upload is safe on the server
            }
        }
        /// <summary>true = answers, false = reachable but not answering, null = unreachable.</summary>
        async Task<bool?> Check(int ms, CancellationToken tok)
        {
            var r = await _rc.Call("operations/stat", new Dictionary<string, object> { { "fs", _fs }, { "remote", ".citadel" }, { "opt", new Dictionary<string, object> { { "filesOnly", true } } } }, ms, tok).ConfigureAwait(false);
            if (r != null) return true;
            if (await EngineTools.Reachable(_p.C.Host, _p.C.Port, 5000, tok).ConfigureAwait(false)) return false;
            return null;
        }
        async Task RetryUploads(CancellationToken tok)
        {
            var q = await _rc.Call("vfs/queue", null, 4000, tok).ConfigureAwait(false);
            foreach (var i in EngineTools.List(q, "queue"))
                if (EngineTools.L(i, "tries") > 0 && !IsTrue(i, "uploading"))
                    await _rc.Call("vfs/queue-set-expiry", new Dictionary<string, object> { { "id", EngineTools.L(i, "id") }, { "expiry", 0 } }, 3000, tok).ConfigureAwait(false);
        }
        static bool IsTrue(Dictionary<string, object> d, string k) { object o; return d.TryGetValue(k, out o) && o is bool && (bool)o; }

        internal static int PauseBeforeWipe = 0; // tests only: makes a transfer that starts right before the wipe easy to hit
        async Task<DriveStatus> Measure(Dictionary<string, object> stats, Dictionary<string, object> vfs, double secs, bool first, CancellationToken tok)
        {
            var s = new DriveStatus { State = DriveState.Connected, DriveLetter = _letter + ":" };
            object o; var disk = vfs.TryGetValue("diskCache", out o) ? o as Dictionary<string, object> : null;
            s.PendingUploads = (int)(EngineTools.L(disk, "uploadsInProgress") + EngineTools.L(disk, "uploadsQueued"));
            long total = EngineTools.L(stats, "bytes"), delta = Math.Max(0, total - _lastBytes); _lastBytes = total;
            // Only uploads have a destination; that is how rclone's one byte counter is split by direction.
            long up = 0; var seen = new Dictionary<string, long[]>(); bool busy = false;
            foreach (var t in EngineTools.List(stats, "transferring"))
            {
                busy = true;
                string n = EngineTools.S(t, "name"); long b = EngineTools.L(t, "bytes");
                if (s.ActiveFiles.Count < 5) { string leaf = n.Substring(n.LastIndexOf('/') + 1); if (!s.ActiveFiles.Contains(leaf)) s.ActiveFiles.Add(leaf); }
                if (EngineTools.S(t, "dstFs") == "") continue;
                long[] was; if (!_upSeen.TryGetValue(n, out was)) was = new long[2];
                up += b >= was[0] ? b - was[0] : b; seen[n] = new[] { b, EngineTools.L(t, "size") };
            }
            foreach (var kv in _upSeen) if (!seen.ContainsKey(kv.Key)) up += Math.Max(0, kv.Value[1] - kv.Value[0]); // finished since last look
            if (delta > 0 || (!busy && EngineTools.L(stats, "transfers") + EngineTools.L(stats, "errors") + total > 0))
            {
                // Small files that came and went between two looks.
                var done = delta > 0 || EngineTools.L(stats, "transfers") > 0 ? await _rc.Call("core/transferred", null, 4000, tok).ConfigureAwait(false) : null;
                foreach (var t in EngineTools.List(done, "transferred"))
                {
                    if (EngineTools.S(t, "dstFs") == "" || !_counted.Add((EngineTools.S(t, "name") + "|" + EngineTools.S(t, "completed_at")).GetHashCode())) continue;
                    // Renames on the server are listed too, but those have the server on both sides.
                    if (_renames != null && EngineTools.S(t, "error") == "" && EngineTools.S(t, "srcFs") != EngineTools.S(t, "dstFs")) _renames.Uploaded(EngineTools.S(t, "name"), EngineTools.L(t, "size"));
                    if (!_upSeen.ContainsKey(EngineTools.S(t, "name"))) up += EngineTools.L(t, "bytes");
                }
                // As soon as nothing is moving, wipe rclone's list of finished transfers (at most 100 names)
                // and its last error. Doing it earlier would also wipe the live ones. Nor while an upload waits: one that
                // finished between reading the list and wiping it would go unnoticed, and RenameGuard must see them all.
                // By name: without one, rclone throws its counters away, and a transfer that has just begun goes on counting
                // in the discarded ones. Its speed then showed as 0 until it was over.
                if (!busy && s.PendingUploads == 0 && PauseBeforeWipe > 0) await Task.Delay(PauseBeforeWipe, tok).ConfigureAwait(false);
                if (!busy && s.PendingUploads == 0 && await _rc.Call("core/stats-reset", new Dictionary<string, object> { { "group", "global_stats" } }, 4000, tok).ConfigureAwait(false) != null) { _lastBytes = 0; _counted.Clear(); }
            }
            _upSeen = seen;
            up = Math.Min(up, delta);
            if (!first) { s.UploadBytesPerSec = Math.Round(up / secs); s.DownloadBytesPerSec = Math.Round((delta - up) / secs); }
            if (s.PendingUploads > 0)
            {
                var q = await _rc.Call("vfs/queue", null, 4000, tok).ConfigureAwait(false);
                foreach (var i in EngineTools.List(q, "queue"))
                {
                    long tries = EngineTools.L(i, "tries");
                    if (tries > 1 || (tries == 1 && !IsTrue(i, "uploading"))) s.FailedUploads++;
                }
            }
            return s;
        }

        // ---- keeping open folders current ----
        sealed class Folder { public string Seen; public double Due; public bool Busy; }
        readonly Dictionary<string, Folder> _folders = new Dictionary<string, Folder>(StringComparer.OrdinalIgnoreCase);
        readonly SemaphoreSlim _listing = new SemaphoreSlim(2);
        static readonly Stopwatch Clock = Stopwatch.StartNew();

        public void FoldersOpen(List<string> paths, int every)
        {
            var open = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (string p in paths)
            {
                string unc = @"\\Citadel\" + _name;
                if (p.StartsWith(_letter + ":", StringComparison.OrdinalIgnoreCase)) open.Add(p.Substring(2).Trim('\\').Replace('\\', '/'));
                else if (p.StartsWith(unc, StringComparison.OrdinalIgnoreCase) && (p.Length == unc.Length || p[unc.Length] == '\\')) open.Add(p.Substring(unc.Length).Trim('\\').Replace('\\', '/'));
            }
            lock (_folders)
            {
                foreach (string gone in _folders.Keys.Where(k => !open.Contains(k)).ToList()) _folders.Remove(gone);
                foreach (string rel in open)
                {
                    Folder f; if (!_folders.TryGetValue(rel, out f)) _folders[rel] = f = new Folder();
                    if (f.Busy || Clock.Elapsed.TotalSeconds < f.Due) continue;
                    f.Busy = true;
                    EngineTools.Forget(CheckFolder(rel, f, every));
                }
            }
        }
        async Task CheckFolder(string rel, Folder f, int every)
        {
            double took = 0; int count = 0;
            await _listing.WaitAsync().ConfigureAwait(false);
            try
            {
                if (_stopping) return;
                double t = Clock.Elapsed.TotalSeconds;
                var r = await _rc.Call("operations/list", new Dictionary<string, object> { { "fs", _fs }, { "remote", rel }, { "opt", new Dictionary<string, object> { { "noMimeType", true } } } }, 60000).ConfigureAwait(false);
                took = Clock.Elapsed.TotalSeconds - t;
                if (r == null) { took = Math.Max(took, 1); return; }
                var names = new List<string>();
                foreach (var i in EngineTools.List(r, "list")) names.Add(EngineTools.S(i, "Name") + "|" + EngineTools.L(i, "Size") + "|" + EngineTools.S(i, "ModTime"));
                count = names.Count; names.Sort(StringComparer.Ordinal);
                string sig = EngineTools.Sha(string.Join("\n", names));
                if (sig == f.Seen) return;
                await Reload(rel).ConfigureAwait(false);
                f.Seen = sig;
            }
            finally
            {
                _listing.Release();
                // Never spend more than about a tenth of the time looking at one folder.
                double gap = Math.Max(Math.Max(every, took * 10), count > 10000 ? 60 : count > 2000 ? 15 : 0);
                lock (_folders) { f.Due = Clock.Elapsed.TotalSeconds + gap - 0.5; f.Busy = false; }
            }
        }
        async Task Reload(string rel)
        {
            var a = new Dictionary<string, object>(); if (rel != "") a["dir"] = rel;
            await _rc.Call("vfs/refresh", a, 60000).ConfigureAwait(false);
            await Task.Delay(1100).ConfigureAwait(false); // Windows itself may hold the old listing for a second
            if (!_stopping) ExplorerWatch.FolderChanged(Root + rel.Replace('/', '\\'));
        }
        public async Task Refresh()
        {
            // Not vfs/forget: in rclone 1.69 it can crash the process if a file is created at the same moment.
            List<string> open; lock (_folders) open = _folders.Keys.ToList();
            if (!open.Contains("")) open.Add("");
            await Task.WhenAll(open.Select(Reload)).ConfigureAwait(false);
        }

        /// <summary>Unmount politely, then firmly. Changed files are on disk already, so force loses nothing.</summary>
        public async Task Stop()
        {
            _stopping = true;
            if (_renames != null)
            {
                if (_child != null && !_child.Exited && _renames.Any)
                    using (var limit = new CancellationTokenSource(5000))
                        try
                        {
                            var done = await _rc.Call("core/transferred", null, 2000, limit.Token).ConfigureAwait(false);
                            foreach (var t in EngineTools.List(done, "transferred")) if (EngineTools.S(t, "dstFs") != "" && EngineTools.S(t, "error") == "" && EngineTools.S(t, "srcFs") != EngineTools.S(t, "dstFs")) _renames.Uploaded(EngineTools.S(t, "name"), EngineTools.L(t, "size"));
                            await _renames.Flush(limit.Token).ConfigureAwait(false);
                        }
                        catch (Exception) { }   // the drive closes either way
                _renames.Dispose(); _renames = null;
            }
            if (_child == null) return;
            if (!_child.Exited)
            {
                await _rc.Call("core/quit", null, 3000).ConfigureAwait(false);
                await _child.WaitExit(6000).ConfigureAwait(false);
            }
            await Task.Run(() => _child.Dispose()).ConfigureAwait(false);
            _rc.Dispose();
            await Task.Run(() => { ExplorerWatch.DriveRemoved(Root); ExplorerWatch.ForgetName(_name); }).ConfigureAwait(false);
        }
    }
}
