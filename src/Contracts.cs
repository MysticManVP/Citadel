using System;
using System.Collections.Generic;
using System.Threading.Tasks;

// Shared contract. Every other file codes against this one; do not change it without
// updating DESIGN.md and all implementers.
namespace Citadel
{
    public enum Protocol { Sftp, FtpsExplicit, FtpsImplicit }
    public enum AuthKind { Password, KeyFile }

    /// <summary>One saved server. Plain data; secrets are plaintext in memory only
    /// (the store encrypts them with DPAPI on disk).</summary>
    public sealed class ServerConfig
    {
        public string Id = Guid.NewGuid().ToString("N");
        public string Name = "";
        public Protocol Protocol = Protocol.Sftp;
        public string Host = "";
        public int Port = 22;
        public string User = "";
        public AuthKind Auth = AuthKind.Password;
        public string Password = "";
        public string KeyFile = "";
        public string KeyPassphrase = "";
        /// <summary>"" = the login's home folder, "/" = server root.</summary>
        public string RemotePath = "";
        /// <summary>"X:" form. "" = pick a free letter at connect time.</summary>
        public string DriveLetter = "";
        public bool ConnectAtStart = true;
        public bool ReadOnly = false;
        /// <summary>Bytes per second; 0 = unlimited.</summary>
        public long DownloadLimit = 0;
        public long UploadLimit = 0;
        /// <summary>FTPS only: accept a certificate Windows does not trust, but ONLY the one pinned
        /// in PinnedCertificate. Never means "accept anything".</summary>
        public bool AllowUntrustedCertificate = false;
        /// <summary>FTPS only: PEM of the exact certificate the user chose to trust.</summary>
        public string PinnedCertificate = "";
        /// <summary>SFTP only: known_hosts lines pinned when the user trusted the server.</summary>
        public string PinnedHostKeys = "";
        /// <summary>SFTP only: result of banner probe, tunes packet size. Null = not probed.</summary>
        public string ServerBanner = null;

        public ServerConfig Clone() { return (ServerConfig)MemberwiseClone(); }
        public static int DefaultPort(Protocol p)
        { return p == Protocol.Sftp ? 22 : p == Protocol.FtpsImplicit ? 990 : 21; }
    }

    public sealed class AppSettings
    {
        public bool StartWithWindows = true;
        public bool CloseToTray = true;
        /// <summary>How often folders open in Explorer are checked for remote changes.</summary>
        public int LiveRefreshSeconds = 3;
        /// <summary>Look for a new version once a day. Installing always needs a click.</summary>
        public bool AutoCheckUpdates = true;
    }

    public enum DriveState { Disconnected, Connecting, Connected, Offline, Disconnecting, Error }

    /// <summary>Immutable snapshot the UI renders.</summary>
    public sealed class DriveStatus
    {
        public DriveState State;
        public string DriveLetter = "";      // actual letter while mounted
        public string Message = "";          // plain-English, safe to show as is
        public double DownloadBytesPerSec;
        public double UploadBytesPerSec;
        public int PendingUploads;           // queued + in progress, not yet on the server
        public int FailedUploads;
        public List<string> ActiveFiles = new List<string>(); // up to 5 names
    }

    public sealed class TestResult
    {
        public bool Ok;
        public string Message = "";          // plain-English
        /// <summary>SFTP: the key(s) the server presents, known_hosts format, and a SHA256 fingerprint.</summary>
        public string HostKeys = "";
        public string Fingerprint = "";
        /// <summary>True if cfg.PinnedHostKeys was set and the server now presents something else.</summary>
        public bool HostKeyChanged;
        /// <summary>FTPS: failure was only the certificate not being trusted.</summary>
        public bool CertificateUntrusted;
        /// <summary>FTPS: certificate presented (PEM) and its SHA256 fingerprint.</summary>
        public string CertificatePem = "";
        public string CertificateFingerprint = "";
        /// <summary>True if cfg.PinnedCertificate was set and the server now presents another one.</summary>
        public bool CertificateChanged;
        public string ServerBanner;
    }

    /// <summary>Owned by Engine.cs. Methods never block the caller and never throw for
    /// connection problems; they report through status.</summary>
    public interface IDriveManager : IDisposable
    {
        /// <summary>(serverId, status). Raised on a background thread.</summary>
        event Action<string, DriveStatus> StatusChanged;
        DriveStatus GetStatus(string serverId);
        /// <summary>Does not change saved state. Credentials are never sent to a server the user has not
        /// confirmed. SFTP: with cfg.PinnedHostKeys empty, only scans and returns Ok=false with HostKeys and
        /// Fingerprint, without logging in. FTPS: an untrusted certificate that is not the pinned one is
        /// returned the same way, without logging in. Logs in only once identity is established.</summary>
        Task<TestResult> TestAsync(ServerConfig cfg);
        /// <summary>Refuses (state Error, plain message) an SFTP server with no pinned key: never adopts one.</summary>
        Task ConnectAsync(ServerConfig cfg);
        /// <summary>Unmount. Pending uploads stay in the cache and resume at next connect.</summary>
        Task DisconnectAsync(string serverId);
        /// <summary>Applies immediately without remounting.</summary>
        Task SetLimitsAsync(string serverId, long downloadBytesPerSec, long uploadBytesPerSec);
        /// <summary>Drop cached listings and nudge Explorer.</summary>
        Task RefreshAsync(string serverId);
        /// <summary>Delete the on-disk cache of a disconnected server.</summary>
        void DeleteCache(string serverId);
        void ApplySettings(AppSettings settings);
        List<string> FreeDriveLetters();     // "Z:" first, down to "D:"
    }

    public sealed class UpdateInfo
    {
        public string Version = "";
        public string Notes = "";            // plain text, already signature-checked
        public long SizeBytes;
    }

    /// <summary>Owned by Updater.cs, class Updater, ctor (). Methods throw UpdateException (safe,
    /// plain-English Message) on failure.</summary>
    public interface IUpdater
    {
        /// <summary>False when this build has no update address; hide update UI except the version.</summary>
        bool Configured { get; }
        /// <summary>Null = up to date.</summary>
        Task<UpdateInfo> CheckAsync();
        /// <summary>Downloads and fully verifies. Progress is 0..1.</summary>
        Task DownloadAsync(UpdateInfo update, IProgress<double> progress, System.Threading.CancellationToken cancel);
        /// <summary>Call only after drives are disconnected. Swaps the exe and starts the new one;
        /// the caller then exits at once.</summary>
        void ApplyAndRestart(UpdateInfo update);
    }

    public sealed class UpdateException : Exception
    {
        public UpdateException(string message) : base(message) { }
    }

    /// <summary>Owned by Store.cs.</summary>
    public interface IStore
    {
        List<ServerConfig> Servers { get; }
        AppSettings Settings { get; }
        void Save();                         // atomic write, secrets DPAPI-encrypted
    }

    /// <summary>Folders. DataRoot can be redirected with CITADEL_DATA (used by tests).</summary>
    public static class Paths
    {
        public static string DataRoot
        {
            get
            {
                string o = Environment.GetEnvironmentVariable("CITADEL_DATA");
                return string.IsNullOrEmpty(o) ? System.IO.Path.Combine(
                    Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Citadel") : o;
            }
        }
        public static string ConfigFile { get { return System.IO.Path.Combine(DataRoot, "servers.json"); } }
        public static string EngineExe { get { return System.IO.Path.Combine(DataRoot, "engine", "rclone.exe"); } }
        public static string LogDir { get { return System.IO.Path.Combine(DataRoot, "logs"); } }
        public static string CacheDir(string serverId) { return System.IO.Path.Combine(DataRoot, "cache", serverId); }
        public static string HostKeyFile(string serverId) { return System.IO.Path.Combine(DataRoot, "hostkeys", serverId); }
    }
}
