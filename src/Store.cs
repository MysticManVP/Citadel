using System;
using System.Collections;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Web.Script.Serialization;

namespace Citadel
{
    /// <summary>Saved servers and settings in Paths.ConfigFile. Secrets and everything that
    /// identifies a server (address, user, names, paths, pins) are DPAPI (CurrentUser) encrypted.
    /// Code that changes Servers from more than one thread should lock(Servers) while doing so;
    /// Save() takes the same lock for its snapshot.</summary>
    public sealed class Store : IStore
    {
        static readonly object FileLock = new object();
        static readonly byte[] Entropy = Encoding.UTF8.GetBytes("Citadel.secret.v1");

        readonly string _path;
        readonly List<ServerConfig> _servers = new List<ServerConfig>();
        AppSettings _settings = new AppSettings();
        // Set when the file on disk holds something we could not load. It is copied aside before being replaced.
        bool _preserveBeforeSave, _preserveBackup;
        // Fields Windows could not decrypt this time, as stored. They are written back unchanged until the user
        // edits that server (which replaces the object), so a temporary failure never erases them.
        readonly Dictionary<ServerConfig, Dictionary<string, string>> _sealed = new Dictionary<ServerConfig, Dictionary<string, string>>();
        HashSet<string> _savedIds = new HashSet<string>();

        public List<ServerConfig> Servers { get { return _servers; } }
        public AppSettings Settings { get { return _settings; } }

        public Store() : this(Paths.ConfigFile) { }

        internal Store(string path)
        {
            _path = path;
            lock (FileLock) Load();
        }

        string BackupPath { get { return _path + ".bak"; } }

        // ---------------------------------------------------------------- load

        enum ReadResult { Ok, Missing, Damaged, Unreadable }

        void Load()
        {
            RemoveUnfinished();
            Dictionary<string, object> root;
            ReadResult r = Read(_path, out root);
            if (r == ReadResult.Ok) { Apply(root); return; }

            if (r == ReadResult.Damaged)
            {
                // If the copy fails now, Save() tries again and refuses to overwrite without one.
                _preserveBeforeSave = !TryKeepCopy("damaged", _path);
            }
            else if (r == ReadResult.Unreadable) _preserveBeforeSave = true;

            ReadResult b = Read(BackupPath, out root);
            if (b == ReadResult.Ok) Apply(root);
            else if (b != ReadResult.Missing) _preserveBackup = !TryKeepCopy("damaged", BackupPath);
        }

        /// <summary>A crash during a save can leave a half-written copy.</summary>
        void RemoveUnfinished()
        {
            try
            {
                string dir = Path.GetDirectoryName(Path.GetFullPath(_path));
                if (!Directory.Exists(dir)) return;
                foreach (string f in Directory.GetFiles(dir, Path.GetFileName(_path) + "*"))
                    if (Path.GetFileName(f).IndexOf(".tmp-", StringComparison.Ordinal) > 0) File.Delete(f);
            }
            catch (IOException) { }
            catch (UnauthorizedAccessException) { }
        }

        static ReadResult Read(string path, out Dictionary<string, object> root)
        {
            root = null;
            string text = null;
            for (int attempt = 0; ; attempt++)
            {
                try
                {
                    if (!File.Exists(path)) return ReadResult.Missing;
                    text = File.ReadAllText(path, Encoding.UTF8);
                    break;
                }
                catch (Exception e)
                {
                    if (!(e is IOException || e is UnauthorizedAccessException)) return ReadResult.Unreadable;
                    if (attempt >= 4) return ReadResult.Unreadable;
                    Thread.Sleep(50);
                }
            }
            try
            {
                var json = new JavaScriptSerializer { MaxJsonLength = int.MaxValue };
                root = json.DeserializeObject(text) as Dictionary<string, object>;
            }
            catch (Exception) { root = null; }
            if (root == null) return ReadResult.Damaged;
            object servers;
            if (!root.TryGetValue("Servers", out servers) || !(servers is IList))
            {
                root = null;
                return ReadResult.Damaged;
            }
            return ReadResult.Ok;
        }

        void Apply(Dictionary<string, object> root)
        {
            var s = new AppSettings();
            var sd = Get(root, "Settings") as Dictionary<string, object>;
            if (sd != null)
            {
                s.StartWithWindows = Bool(sd, "StartWithWindows", s.StartWithWindows);
                s.CloseToTray = Bool(sd, "CloseToTray", s.CloseToTray);
                s.AutoCheckUpdates = Bool(sd, "AutoCheckUpdates", s.AutoCheckUpdates);
                s.LiveRefreshSeconds = (int)Clamp(Long(sd, "LiveRefreshSeconds", s.LiveRefreshSeconds), 1, 3600);
            }
            _settings = s;

            _servers.Clear();
            _sealed.Clear();
            var list = Get(root, "Servers") as IList;
            if (list == null) return;
            var ids = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            bool lostSomething = false;
            foreach (object item in list)
            {
                var d = item as Dictionary<string, object>;
                if (d == null) { lostSomething = true; continue; }
                var c = new ServerConfig();
                string id = Str(d, "Id", "");
                if (SafeId(id) && !ids.Contains(id)) c.Id = id;
                ids.Add(c.Id);
                c.Name = Unprotect(c, d, "NameProtected");
                c.Protocol = Enum<Protocol>(d, "Protocol", Protocol.Sftp);
                c.Host = Unprotect(c, d, "HostProtected").Trim();
                long port = Long(d, "Port", 0);
                c.Port = port >= 1 && port <= 65535 ? (int)port : ServerConfig.DefaultPort(c.Protocol);
                c.User = Unprotect(c, d, "UserProtected");
                c.Auth = Enum<AuthKind>(d, "Auth", AuthKind.Password);
                c.Password = Unprotect(c, d, "PasswordProtected");
                c.KeyFile = Unprotect(c, d, "KeyFileProtected");
                c.KeyPassphrase = Unprotect(c, d, "KeyPassphraseProtected");
                c.RemotePath = Unprotect(c, d, "RemotePathProtected");
                c.DriveLetter = Letter(Str(d, "DriveLetter", ""));
                c.ConnectAtStart = Bool(d, "ConnectAtStart", true);
                c.ReadOnly = Bool(d, "ReadOnly", false);
                c.DownloadLimit = Clamp(Long(d, "DownloadLimit", 0), 0, 1L << 50);
                c.UploadLimit = Clamp(Long(d, "UploadLimit", 0), 0, 1L << 50);
                c.AllowUntrustedCertificate = Bool(d, "AllowUntrustedCertificate", false);
                c.PinnedHostKeys = Unprotect(c, d, "PinnedHostKeysProtected");
                c.PinnedCertificate = Unprotect(c, d, "PinnedCertificateProtected");
                string banner = Unprotect(c, d, "ServerBannerProtected");
                c.ServerBanner = banner.Length == 0 ? null : banner;
                _servers.Add(c);
            }
            _savedIds = Ids(_servers);
            if (lostSomething && !TryKeepCopy("unreadable", _path)) _preserveBeforeSave = true;
        }

        static HashSet<string> Ids(IEnumerable<ServerConfig> servers)
        {
            var ids = new HashSet<string>();
            foreach (ServerConfig c in servers) if (c != null) ids.Add(c.Id);
            return ids;
        }

        // ---------------------------------------------------------------- save

        public void Save()
        {
            lock (FileLock)
            {
                string text = Serialize();
                string dir = Path.GetDirectoryName(Path.GetFullPath(_path));
                Directory.CreateDirectory(dir);

                Dictionary<string, object> ignored;
                ReadResult current = Read(_path, out ignored);
                bool damaged = current == ReadResult.Damaged || current == ReadResult.Unreadable;
                if (current != ReadResult.Missing && (damaged || _preserveBeforeSave) && !TryKeepCopy("damaged", _path)
                    || _preserveBackup && File.Exists(BackupPath) && !TryKeepCopy("damaged", BackupPath))
                    throw new IOException("The saved server list cannot be read, so it was not overwritten.");
                _preserveBeforeSave = _preserveBackup = false;

                WriteWhole(_path, text);

                HashSet<string> now;
                lock (_servers) now = Ids(_servers);
                var removed = new HashSet<string>(_savedIds);
                removed.ExceptWith(now);
                _savedIds = now;
                // The backup is a second copy of the same list, for when the first is damaged. An older list
                // would still hold removed servers and replaced passwords.
                try { WriteWhole(BackupPath, text); }
                catch (IOException) { if (removed.Count > 0) TryDelete(BackupPath); }
                catch (UnauthorizedAccessException) { if (removed.Count > 0) TryDelete(BackupPath); }
                if (removed.Count > 0) ForgetInCopies(removed);
            }
        }

        /// <summary>Written beside the target, flushed, then put in its place in one step.</summary>
        static void WriteWhole(string path, string text)
        {
            string tmp = path + ".tmp-" + Guid.NewGuid().ToString("N");
            try
            {
                using (var f = new FileStream(tmp, FileMode.CreateNew, FileAccess.Write, FileShare.None))
                {
                    byte[] bytes = new UTF8Encoding(false).GetBytes(text);
                    f.Write(bytes, 0, bytes.Length);
                    f.Flush(true);
                }
                for (int attempt = 0; !Setup.ReplaceAtomically(tmp, path); attempt++)
                {
                    if (attempt >= 9) throw new IOException("The file could not be replaced.");
                    Thread.Sleep(50);
                }
            }
            finally { TryDelete(tmp); }
        }

        static void TryDelete(string path)
        {
            try { File.Delete(path); }
            catch (IOException) { }
            catch (UnauthorizedAccessException) { }
        }

        /// <summary>Takes removed servers out of the copies kept of damaged lists too.</summary>
        void ForgetInCopies(HashSet<string> removed)
        {
            foreach (string f in Copies("damaged").Concat(Copies("unreadable")))
            {
                try
                {
                    string text = File.ReadAllText(f, Encoding.UTF8);
                    if (!removed.Any(id => text.IndexOf(id, StringComparison.OrdinalIgnoreCase) >= 0)) continue;
                    Dictionary<string, object> root;
                    if (Read(f, out root) == ReadResult.Ok)
                    {
                        root["Servers"] = ((IList)root["Servers"]).Cast<object>().Where(s =>
                        {
                            var d = s as Dictionary<string, object>;
                            return d == null || !removed.Contains(Str(d, "Id", ""));
                        }).ToArray();
                        WriteWhole(f, new JavaScriptSerializer { MaxJsonLength = int.MaxValue }.Serialize(root));
                    }
                    else File.Delete(f);   // the list it was kept for has been recovered: the removed server was in it
                }
                catch (IOException) { }
                catch (UnauthorizedAccessException) { }
            }
        }

        string[] Copies(string why)
        {
            try { return Directory.GetFiles(Path.GetDirectoryName(Path.GetFullPath(_path)), Path.GetFileName(_path) + "." + why + "-*"); }
            catch (IOException) { return new string[0]; }
            catch (UnauthorizedAccessException) { return new string[0]; }
        }

        string Serialize()
        {
            ServerConfig[] snapshot;
            lock (_servers) snapshot = _servers.ToArray();

            var servers = new List<object>();
            foreach (ServerConfig c in snapshot)
            {
                if (c == null) continue;
                servers.Add(new Dictionary<string, object>
                {
                    { "Id", c.Id }, { "NameProtected", Protect(c, "NameProtected", c.Name) }, { "Protocol", c.Protocol.ToString() },
                    { "HostProtected", Protect(c, "HostProtected", c.Host) }, { "Port", c.Port }, { "UserProtected", Protect(c, "UserProtected", c.User) },
                    { "Auth", c.Auth.ToString() }, { "PasswordProtected", Protect(c, "PasswordProtected", c.Password) },
                    { "KeyFileProtected", Protect(c, "KeyFileProtected", c.KeyFile) }, { "KeyPassphraseProtected", Protect(c, "KeyPassphraseProtected", c.KeyPassphrase) },
                    { "RemotePathProtected", Protect(c, "RemotePathProtected", c.RemotePath) }, { "DriveLetter", c.DriveLetter ?? "" },
                    { "ConnectAtStart", c.ConnectAtStart }, { "ReadOnly", c.ReadOnly },
                    { "DownloadLimit", c.DownloadLimit }, { "UploadLimit", c.UploadLimit },
                    { "AllowUntrustedCertificate", c.AllowUntrustedCertificate },
                    { "PinnedHostKeysProtected", Protect(c, "PinnedHostKeysProtected", c.PinnedHostKeys) }, { "PinnedCertificateProtected", Protect(c, "PinnedCertificateProtected", c.PinnedCertificate) },
                    { "ServerBannerProtected", Protect(c, "ServerBannerProtected", c.ServerBanner) }
                });
            }
            AppSettings s = _settings;
            var root = new Dictionary<string, object>
            {
                { "Version", 1 },
                { "Settings", new Dictionary<string, object>
                    {
                        { "StartWithWindows", s.StartWithWindows }, { "CloseToTray", s.CloseToTray },
                        { "LiveRefreshSeconds", s.LiveRefreshSeconds },
                        { "AutoCheckUpdates", s.AutoCheckUpdates }
                    } },
                { "Servers", servers }
            };
            return new JavaScriptSerializer { MaxJsonLength = int.MaxValue }.Serialize(root);
        }

        bool TryKeepCopy(string why, string source)
        {
            try
            {
                byte[] content = File.ReadAllBytes(source);
                foreach (string f in Copies(why)) if (File.ReadAllBytes(f).SequenceEqual(content)) return true;   // kept before
                string stem = _path + "." + why + "-" + DateTime.Now.ToString("yyyyMMdd-HHmmss", CultureInfo.InvariantCulture);
                string target = stem;
                for (int i = 2; File.Exists(target); i++) target = stem + "-" + i;
                using (var to = new FileStream(target, FileMode.CreateNew, FileAccess.Write, FileShare.None))
                {
                    to.Write(content, 0, content.Length);
                    to.Flush(true);
                }
                return true;
            }
            catch (IOException) { return false; }
            catch (UnauthorizedAccessException) { return false; }
        }

        // ---------------------------------------------------------------- values

        string Protect(ServerConfig c, string field, string plain)
        {
            if (string.IsNullOrEmpty(plain))
            {
                Dictionary<string, string> kept; string stored;
                return _sealed.TryGetValue(c, out kept) && kept.TryGetValue(field, out stored) ? stored : "";
            }
            return Convert.ToBase64String(ProtectedData.Protect(Encoding.UTF8.GetBytes(plain), Entropy, DataProtectionScope.CurrentUser));
        }

        string Unprotect(ServerConfig c, Dictionary<string, object> d, string field)
        {
            string stored = Str(d, field, "");
            if (string.IsNullOrEmpty(stored)) return "";
            try
            {
                return Encoding.UTF8.GetString(ProtectedData.Unprotect(Convert.FromBase64String(stored), Entropy, DataProtectionScope.CurrentUser));
            }
            catch (FormatException) { }
            catch (CryptographicException) { }
            Dictionary<string, string> kept;
            if (!_sealed.TryGetValue(c, out kept)) _sealed[c] = kept = new Dictionary<string, string>();
            kept[field] = stored;
            return "";
        }

        static object Get(Dictionary<string, object> d, string key)
        {
            object v;
            return d.TryGetValue(key, out v) ? v : null;
        }

        static string Str(Dictionary<string, object> d, string key, string fallback)
        { return Get(d, key) as string ?? fallback; }

        static bool Bool(Dictionary<string, object> d, string key, bool fallback)
        {
            object v = Get(d, key);
            if (v is bool) return (bool)v;
            bool b;
            return v is string && bool.TryParse((string)v, out b) ? b : fallback;
        }

        static long Long(Dictionary<string, object> d, string key, long fallback)
        {
            object v = Get(d, key);
            if (v == null || v is bool) return fallback;
            double n;
            try { n = Convert.ToDouble(v, CultureInfo.InvariantCulture); }
            catch (FormatException) { return fallback; }
            catch (InvalidCastException) { return fallback; }
            catch (OverflowException) { return fallback; }
            if (double.IsNaN(n)) return fallback;
            if (n >= long.MaxValue) return long.MaxValue;
            if (n <= long.MinValue) return long.MinValue;
            return (long)n;
        }

        static long Clamp(long v, long min, long max) { return v < min ? min : v > max ? max : v; }

        static T Enum<T>(Dictionary<string, object> d, string key, T fallback) where T : struct
        {
            object v = Get(d, key);
            if (v == null) return fallback;
            T result;
            return System.Enum.TryParse(Convert.ToString(v, CultureInfo.InvariantCulture), true, out result)
                && System.Enum.IsDefined(typeof(T), result) ? result : fallback;
        }

        // Ids become folder names, so anything that could leave the data folder is replaced.
        static bool SafeId(string id)
        {
            if (id.Length == 0 || id.Length > 64) return false;
            foreach (char ch in id)
                if (!(ch >= 'a' && ch <= 'z' || ch >= 'A' && ch <= 'Z' || ch >= '0' && ch <= '9' || ch == '-' || ch == '_'))
                    return false;
            return true;
        }

        static string Letter(string s)
        {
            s = s.Trim().TrimEnd('\\', ':').ToUpperInvariant();
            return s.Length == 1 && s[0] >= 'D' && s[0] <= 'Z' ? s + ":" : "";
        }
    }
}
