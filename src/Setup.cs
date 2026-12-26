using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Threading.Tasks;
using System.Windows.Forms;
using Microsoft.Win32;

// Windows' own libraries come from System32 only, never from the folder the exe was started in (such as Downloads).
[assembly: DefaultDllImportSearchPaths(DllImportSearchPath.System32)]

namespace Citadel
{
    /// <summary>Build constants. build.ps1 generates the other half; without it the hashes are empty.</summary>
    internal static partial class BuildInfo
    {
        public static readonly string Version;
        public static readonly string EngineSha256;
        public static readonly string MsiSha256;

        static BuildInfo()
        {
            string version = "0.0.0", engine = "", msi = "";
            Fill(ref version, ref engine, ref msi);
            Version = version;
            EngineSha256 = engine;
            MsiSha256 = msi;
        }

        static partial void Fill(ref string version, ref string engineSha256, ref string msiSha256);
    }

    /// <summary>Every place Setup writes to, so tests can point it at a scratch folder and key.</summary>
    internal sealed class SetupContext
    {
        public string InstallDir;
        public string StartMenuDir;
        public string SourceExe;
        public string DataRoot;
        public RegistryKey Registry;
        public string RunKey = @"Software\Microsoft\Windows\CurrentVersion\Run";
        public string UninstallKey = @"Software\Microsoft\Windows\CurrentVersion\Uninstall\Citadel";
        public Func<string, MessageBoxButtons, MessageBoxIcon, DialogResult> Ask = (text, buttons, icon) =>
            MessageBox.Show(text, "Uninstall Citadel", buttons, icon,
                buttons == MessageBoxButtons.OK ? MessageBoxDefaultButton.Button1 : MessageBoxDefaultButton.Button2);

        public string InstalledExe { get { return Path.Combine(InstallDir, "Citadel.exe"); } }
        public string Shortcut { get { return Path.Combine(StartMenuDir, "Citadel.lnk"); } }

        public static SetupContext Default()
        {
            return new SetupContext
            {
                InstallDir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), @"Programs\Citadel"),
                StartMenuDir = Environment.GetFolderPath(Environment.SpecialFolder.Programs),
                SourceExe = Assembly.GetExecutingAssembly().Location,
                DataRoot = Paths.DataRoot,
                Registry = Microsoft.Win32.Registry.CurrentUser
            };
        }
    }

    public static class Setup
    {
        const string MsiSigner = "NAVIMATICS LLC";
        static readonly object EngineLock = new object();

        static bool DataRedirected
        { get { return !string.IsNullOrEmpty(Environment.GetEnvironmentVariable("CITADEL_DATA")); } }

        // ================================================================ driver

        public static bool DriverInstalled()
        {
            try
            {
                using (RegistryKey hklm = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry32))
                using (RegistryKey key = hklm.OpenSubKey(@"SOFTWARE\WinFsp"))
                {
                    string dir = key == null ? null : key.GetValue("InstallDir") as string;
                    if (string.IsNullOrEmpty(dir)) return false;
                    string arch = Environment.GetEnvironmentVariable("PROCESSOR_ARCHITECTURE");
                    string dll = string.Equals(arch, "ARM64", StringComparison.OrdinalIgnoreCase) ? "winfsp-a64.dll"
                        : IntPtr.Size == 8 ? "winfsp-x64.dll" : "winfsp-x86.dll";
                    return File.Exists(Path.Combine(dir, "bin", dll));
                }
            }
            catch (System.Security.SecurityException) { return false; }
            catch (IOException) { return false; }
            catch (UnauthorizedAccessException) { return false; }
            catch (ArgumentException) { return false; }
        }

        /// <summary>False if the user declined or cancelled. Throws with a readable message if the
        /// package fails verification or the installer fails.</summary>
        public static Task<bool> InstallDriverAsync()
        {
            return Task.Run(() =>
            {
                string dir = Path.Combine(Path.GetTempPath(), "Citadel-" + RandomName());
                string msi = Path.Combine(dir, "winfsp.msi");
                try
                {
                    Directory.CreateDirectory(dir);
                    using (Stream source = Resource("winfsp.msi"))
                    using (var target = new FileStream(msi, FileMode.CreateNew, FileAccess.Write, FileShare.None))
                        source.CopyTo(target);

                    // Held open until msiexec exits: others can read the file but not change, rename or delete it.
                    using (new FileStream(msi, FileMode.Open, FileAccess.Read, FileShare.Read))
                    {
                        VerifyMsi(msi);
                        return RunMsi(msi);
                    }
                }
                finally { TryDeleteFile(msi); TryRemoveEmptyDir(dir); }
            });
        }

        static bool RunMsi(string msi)
        {
            var start = new ProcessStartInfo
            {
                FileName = Path.Combine(Environment.SystemDirectory, "msiexec.exe"),
                Arguments = "/i \"" + msi + "\" /passive /norestart",
                WorkingDirectory = Environment.SystemDirectory,
                UseShellExecute = true,
                Verb = "runas"
            };
            int code;
            try
            {
                using (Process p = Process.Start(start))
                {
                    p.WaitForExit();
                    code = p.ExitCode;
                }
            }
            catch (Win32Exception e)
            {
                if (e.NativeErrorCode == 1223) return false;   // UAC prompt declined
                throw;
            }
            if (code == 0 || code == 3010 || code == 1641) return true;
            if (code == 1602) return false;                    // cancelled in the installer
            throw new InvalidOperationException("The WinFsp installer failed (Windows Installer code " + code + ").");
        }

        /// <summary>Throws unless the file has a valid Authenticode signature by NAVIMATICS LLC
        /// and, in a real build, is byte for byte the package embedded at build time.</summary>
        internal static void VerifyMsi(string path)
        {
            string signer = VerifiedSigner(path);
            if (!string.Equals(signer, MsiSigner, StringComparison.Ordinal))
                throw new InvalidOperationException("The WinFsp installer is not signed by " + MsiSigner + " (found: " + signer + "). It was not run.");
            if (BuildInfo.MsiSha256.Length > 0 && !string.Equals(FileSha256(path), BuildInfo.MsiSha256, StringComparison.OrdinalIgnoreCase))
                throw new InvalidOperationException("The WinFsp installer does not match the one this app was built with. It was not run.");
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        struct WinTrustFileInfo
        {
            public uint cbStruct;
            public string pcwszFilePath;
            public IntPtr hFile;
            public IntPtr pgKnownSubject;
        }

        [StructLayout(LayoutKind.Sequential)]
        struct WinTrustData
        {
            public uint cbStruct;
            public IntPtr pPolicyCallbackData, pSIPClientData;
            public uint dwUIChoice, fdwRevocationChecks, dwUnionChoice;
            public IntPtr pFile;
            public uint dwStateAction;
            public IntPtr hWVTStateData, pwszURLReference;
            public uint dwProvFlags, dwUIContext;
            public IntPtr pSignatureSettings;
        }

        [DllImport("wintrust.dll")]
        static extern int WinVerifyTrust(IntPtr hwnd, ref Guid action, ref WinTrustData data);
        [DllImport("wintrust.dll")]
        static extern IntPtr WTHelperProvDataFromStateData(IntPtr state);
        [DllImport("wintrust.dll")]
        static extern IntPtr WTHelperGetProvSignerFromChain(IntPtr provData, uint signer, bool counterSigner, uint counterSignerIndex);
        [DllImport("wintrust.dll")]
        static extern IntPtr WTHelperGetProvCertFromChain(IntPtr signer, uint cert);

        static string VerifiedSigner(string path)
        {
            var file = new WinTrustFileInfo { cbStruct = (uint)Marshal.SizeOf(typeof(WinTrustFileInfo)), pcwszFilePath = path };
            IntPtr filePtr = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(WinTrustFileInfo)));
            Marshal.StructureToPtr(file, filePtr, false);
            var action = new Guid("00AAC56B-CD44-11d0-8CC2-00C04FC295EE");   // WINTRUST_ACTION_GENERIC_VERIFY_V2
            var data = new WinTrustData
            {
                cbStruct = (uint)Marshal.SizeOf(typeof(WinTrustData)),
                dwUIChoice = 2,        // none
                dwUnionChoice = 1,     // file
                pFile = filePtr,
                dwStateAction = 1,     // verify
                dwProvFlags = 0x1000   // cached URL retrieval only, so this never waits on the network
            };
            try
            {
                int result = WinVerifyTrust(new IntPtr(-1), ref action, ref data);
                if (result != 0)
                    throw new InvalidOperationException("The WinFsp installer's digital signature is not valid (0x" + result.ToString("X8") + "). It was not run.");
                IntPtr prov = WTHelperProvDataFromStateData(data.hWVTStateData);
                IntPtr sgnr = prov == IntPtr.Zero ? IntPtr.Zero : WTHelperGetProvSignerFromChain(prov, 0, false, 0);
                IntPtr cert = sgnr == IntPtr.Zero ? IntPtr.Zero : WTHelperGetProvCertFromChain(sgnr, 0);
                if (cert == IntPtr.Zero)
                    throw new InvalidOperationException("The WinFsp installer's signer could not be read. It was not run.");
                // CRYPT_PROVIDER_CERT: DWORD cbStruct (padded to pointer size), then PCCERT_CONTEXT.
                using (var x = new X509Certificate2(Marshal.ReadIntPtr(cert, IntPtr.Size)))
                    return x.GetNameInfo(X509NameType.SimpleName, false);
            }
            finally
            {
                data.dwStateAction = 2;   // close
                WinVerifyTrust(new IntPtr(-1), ref action, ref data);
                Marshal.DestroyStructure(filePtr, typeof(WinTrustFileInfo));
                Marshal.FreeHGlobal(filePtr);
            }
        }

        // ================================================================ engine

        public static void ExtractEngine()
        {
            lock (EngineLock)
            {
                string target = Paths.EngineExe;
                Directory.CreateDirectory(Path.GetDirectoryName(target));
                CleanOld(target);

                string expected = BuildInfo.EngineSha256;
                if (expected.Length == 0)
                    using (Stream s = Resource("rclone.exe")) expected = Sha256(s);
                if (Matches(target, expected)) return;

                string tmp = target + ".new-" + RandomName();
                try
                {
                    using (Stream source = Resource("rclone.exe"))
                    using (var f = new FileStream(tmp, FileMode.CreateNew, FileAccess.Write, FileShare.None))
                        source.CopyTo(f);
                    if (!Matches(tmp, expected))
                        throw new IOException("The drive engine could not be unpacked correctly. Check free disk space and antivirus quarantine.");
                    // Antivirus likes to hold on to programs that are new or in use for a moment.
                    for (var sw = System.Diagnostics.Stopwatch.StartNew(); ; System.Threading.Thread.Sleep(300))
                    {
                        try { ReplaceFile(tmp, target); break; }
                        catch (Exception e)
                        {
                            if (!(e is IOException || e is UnauthorizedAccessException)) throw;
                            if (Matches(target, expected)) break;   // another instance got there first
                            if (sw.ElapsedMilliseconds > 10000) throw;
                        }
                    }
                }
                finally { TryDeleteFile(tmp); }
            }
        }

        static bool Matches(string path, string sha256)
        {
            try { return File.Exists(path) && string.Equals(FileSha256(path), sha256, StringComparison.OrdinalIgnoreCase); }
            catch (IOException) { return false; }
            catch (UnauthorizedAccessException) { return false; }
        }

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        static extern bool MoveFileExW(string from, string to, uint flags);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        static extern bool CreateHardLinkW(string link, string existing, IntPtr security);

        /// <summary>Puts source in target's place in one step, so that a complete file is at target at every
        /// moment, even through a power cut. A running exe can only be replaced while it has a second name;
        /// see AddName. False if Windows refused; nothing has changed then.</summary>
        internal static bool ReplaceAtomically(string source, string target)
        { return MoveFileExW(source, target, 1 | 8); }   // replace existing, write through

        /// <summary>A second name (hard link) for a file. False on drives that cannot do that.</summary>
        internal static bool AddName(string existing, string name)
        { return CreateHardLinkW(name, existing, IntPtr.Zero); }

        /// <summary>Moves source over target. If target is in use its old content is kept under another name
        /// and removed on a later run.</summary>
        static void ReplaceFile(string source, string target)
        {
            if (ReplaceAtomically(source, target)) return;
            string second = target + ".old-" + RandomName();
            if (File.Exists(target) && AddName(target, second))
            {
                bool replaced = ReplaceAtomically(source, target);
                TryDeleteFile(second);
                if (replaced) return;
            }

            string aside = null;
            if (File.Exists(target))
            {
                aside = target + ".old-" + RandomName();
                File.Move(target, aside);
            }
            try { File.Move(source, target); }
            catch
            {
                if (aside != null && !File.Exists(target)) File.Move(aside, target);
                throw;
            }
            if (aside != null) TryDeleteFile(aside);
        }

        internal static void CleanOld(string target)
        {
            string dir = Path.GetDirectoryName(target);
            if (!Directory.Exists(dir)) return;
            foreach (string pattern in new[] { ".old-*", ".new-*" })
                foreach (string f in Directory.GetFiles(dir, Path.GetFileName(target) + pattern))
                    TryDeleteFile(f);
        }

        // ================================================================ install

        /// <summary>True when the caller should start the installed copy and exit: it was just copied
        /// there, or a newer version is already installed (which is never overwritten with an older one).</summary>
        public static bool InstallSelf()
        {
            if (DataRedirected) return false;
            return InstallSelf(SetupContext.Default());
        }

        internal static bool InstallSelf(SetupContext c)
        {
            if (SameDir(Path.GetDirectoryName(c.SourceExe), c.InstallDir)) return false;

            if (File.Exists(c.InstalledExe) && FileVersion(c.InstalledExe) > FileVersion(c.SourceExe)) return true;

            Directory.CreateDirectory(c.InstallDir);
            CleanOld(c.InstalledExe);
            string tmp = c.InstalledExe + ".new-" + RandomName();
            try
            {
                File.Copy(c.SourceExe, tmp, false);
                // On the disk before it takes the old one's place.
                using (var f = new FileStream(tmp, FileMode.Open, FileAccess.Write, FileShare.None)) f.Flush(true);
                ReplaceFile(tmp, c.InstalledExe);
            }
            finally { TryDeleteFile(tmp); }
            TryDeleteFile(Path.Combine(c.InstallDir, "update.state"));

            // The copy succeeded; a missing shortcut or list entry must not stop the app from starting.
            try { CreateShortcut(c); }
            catch (Exception) { }
            try { WriteUninstallEntry(c); }
            catch (Exception) { }
            return true;
        }

        internal static Version FileVersion(string path)
        {
            FileVersionInfo v = FileVersionInfo.GetVersionInfo(path);
            return new Version(v.FileMajorPart, v.FileMinorPart, v.FileBuildPart);
        }

        static void CreateShortcut(SetupContext c)
        {
            Directory.CreateDirectory(c.StartMenuDir);
            Type shellType = Type.GetTypeFromProgID("WScript.Shell", true);
            object shell = Activator.CreateInstance(shellType);
            object link = null;
            try
            {
                link = shellType.InvokeMember("CreateShortcut", BindingFlags.InvokeMethod, null, shell, new object[] { c.Shortcut });
                Set(link, "TargetPath", c.InstalledExe);
                Set(link, "WorkingDirectory", c.InstallDir);
                Set(link, "IconLocation", c.InstalledExe + ",0");
                Set(link, "Description", "SFTP and FTPS servers as drives");
                link.GetType().InvokeMember("Save", BindingFlags.InvokeMethod, null, link, null);
            }
            finally
            {
                if (link != null) Marshal.FinalReleaseComObject(link);
                Marshal.FinalReleaseComObject(shell);
            }
        }

        static void Set(object com, string property, string value)
        { com.GetType().InvokeMember(property, BindingFlags.SetProperty, null, com, new object[] { value }); }

        static void WriteUninstallEntry(SetupContext c)
        {
            using (RegistryKey k = c.Registry.CreateSubKey(c.UninstallKey))
            {
                k.SetValue("DisplayName", "Citadel");
                k.SetValue("DisplayVersion", BuildInfo.Version);
                k.SetValue("Publisher", "Citadel contributors");
                k.SetValue("DisplayIcon", c.InstalledExe + ",0");
                k.SetValue("InstallLocation", c.InstallDir);
                k.SetValue("UninstallString", "\"" + c.InstalledExe + "\" --uninstall");
                k.SetValue("EstimatedSize", (int)(new FileInfo(c.InstalledExe).Length / 1024), RegistryValueKind.DWord);
                k.SetValue("NoModify", 1, RegistryValueKind.DWord);
                k.SetValue("NoRepair", 1, RegistryValueKind.DWord);
            }
        }

        public static void SetAutoStart(bool enabled)
        {
            if (DataRedirected) return;
            SetAutoStart(SetupContext.Default(), enabled);
        }

        internal static void SetAutoStart(SetupContext c, bool enabled)
        {
            using (RegistryKey k = c.Registry.CreateSubKey(c.RunKey))
            {
                if (enabled) k.SetValue("Citadel", "\"" + c.InstalledExe + "\" --tray");
                else k.DeleteValue("Citadel", false);
            }
        }

        // ================================================================ uninstall

        public static void Uninstall()
        {
            // With redirected data (tests) nothing was installed, so only that data is touched.
            Uninstall(SetupContext.Default(), !DataRedirected);
        }

        internal static void Uninstall(SetupContext c, bool removeProgram)
        {
            if (c.Ask("Remove Citadel from this PC?", MessageBoxButtons.YesNo, MessageBoxIcon.Question) != DialogResult.Yes)
                return;

            while (IsRunning(c))
                if (c.Ask("Citadel is still running. Quit it from its tray icon (next to the clock), then press Retry.",
                        MessageBoxButtons.RetryCancel, MessageBoxIcon.Information) != DialogResult.Retry)
                    return;

            int pending = PendingUploads(c.DataRoot);
            if (pending > 0 && c.Ask(pending + (pending == 1 ? " file has" : " files have") +
                    " not finished uploading. Uninstalling deletes the local copy, so those changes would be lost." +
                    "\n\nTo keep them, choose No, start Citadel, reconnect and let the uploads finish." +
                    "\n\nUninstall anyway and lose them?",
                    MessageBoxButtons.YesNo, MessageBoxIcon.Warning) != DialogResult.Yes)
                return;

            DialogResult keep = c.Ask("Keep your saved servers for next time?\n\nYes keeps them. No deletes them, including saved passwords.",
                MessageBoxButtons.YesNoCancel, MessageBoxIcon.Question);
            if (keep != DialogResult.Yes && keep != DialogResult.No) return;

            var problems = new List<string>();
            if (removeProgram)
            {
                Try(problems, "start with Windows setting", () =>
                {
                    using (RegistryKey k = c.Registry.OpenSubKey(c.RunKey, true))
                        if (k != null) k.DeleteValue("Citadel", false);
                });
                Try(problems, "Start menu shortcut", () => File.Delete(c.Shortcut));
                Try(problems, "Installed apps entry", () => c.Registry.DeleteSubKeyTree(c.UninstallKey, false));
            }

            foreach (string name in new[] { "cache", "engine", "logs" })
                Try(problems, name + " folder", () => DeleteTree(Path.Combine(c.DataRoot, name)));
            if (keep == DialogResult.No)
            {
                Try(problems, "host keys", () => DeleteTree(Path.Combine(c.DataRoot, "hostkeys")));
                Try(problems, "saved servers", () =>
                {
                    if (!Directory.Exists(c.DataRoot)) return;
                    foreach (string f in Directory.GetFiles(c.DataRoot, "servers.json*"))
                        File.Delete(f);
                });
            }
            Try(problems, "small settings files", () =>
            {
                if (!Directory.Exists(c.DataRoot)) return;
                foreach (string name in new[] { "update-check", "tray-told", "resume" }) File.Delete(Path.Combine(c.DataRoot, name));
            });
            TryRemoveEmptyDir(c.DataRoot);

            string message = "Citadel has been removed.\n\nThe WinFsp driver stays installed because other apps may use it. " +
                "You can remove it from Windows Settings, Installed apps.";
            if (problems.Count > 0)
                message += "\n\nThese could not be removed: " + string.Join(", ", problems.ToArray()) + ".";
            c.Ask(message, MessageBoxButtons.OK, MessageBoxIcon.Information);

            if (removeProgram) DeleteInstalledAfterExit(c);
        }

        static void Try(List<string> problems, string what, Action action)
        {
            try { action(); }
            catch (IOException) { problems.Add(what); }
            catch (UnauthorizedAccessException) { problems.Add(what); }
            catch (System.Security.SecurityException) { problems.Add(what); }
        }

        /// <summary>True if the installed app or its engine is running (other than this process).
        /// Nothing is stopped; the user is asked to quit it.</summary>
        static bool IsRunning(SetupContext c)
        {
            var wanted = new Dictionary<string, string>
            {
                { "Citadel", c.InstalledExe },
                { "rclone", Path.Combine(c.DataRoot, "engine", "rclone.exe") }
            };
            int self = Process.GetCurrentProcess().Id;
            bool found = false;
            foreach (var pair in wanted)
                foreach (Process p in Process.GetProcessesByName(pair.Key))
                    using (p)
                    {
                        try
                        {
                            if (p.Id != self && string.Equals(p.MainModule.FileName, Path.GetFullPath(pair.Value), StringComparison.OrdinalIgnoreCase))
                                found = true;
                        }
                        catch (Win32Exception) { }             // someone else's or elevated process: not ours
                        catch (InvalidOperationException) { }  // already exited
                    }
            return found;
        }

        internal static int PendingUploads(string dataRoot) { return PendingIn(Path.Combine(dataRoot, "cache")); }

        /// <summary>How many files in this holding folder are not known to be on the server. rclone keeps the
        /// content under "vfs" and a record under "vfsMeta" that says "Dirty": false once it is uploaded.
        /// Whatever cannot be read counts as waiting, so it is never deleted without asking.</summary>
        internal static int PendingIn(string folder)
        {
            string root = LongPath(folder);
            int count = 0;
            var clean = new System.Text.RegularExpressions.Regex("\"Dirty\"\\s*:\\s*false");
            var stack = new Stack<KeyValuePair<string, string>>();   // folder, and which of the two trees it is in
            if (Directory.Exists(root)) stack.Push(new KeyValuePair<string, string>(root, ""));
            while (stack.Count > 0)
            {
                string dir = stack.Peek().Key, kind = stack.Pop().Value;
                try
                {
                    foreach (string f in Directory.GetFiles(dir))
                        if (kind.StartsWith("vfsMeta|"))
                        {
                            try { if (new FileInfo(f).Length > 4 * 1024 * 1024 || !clean.IsMatch(File.ReadAllText(f))) count++; }
                            catch (IOException) { count++; }
                            catch (UnauthorizedAccessException) { count++; }
                        }
                        else if (kind.StartsWith("vfs|"))   // content without a record
                        {
                            string top = kind.Substring(4);
                            if (new FileInfo(f).Length > 0 && !File.Exists(top + "\\vfsMeta" + f.Substring(top.Length + 4))) count++;
                        }
                    foreach (string d in Directory.GetDirectories(dir))
                    {
                        if ((File.GetAttributes(d) & FileAttributes.ReparsePoint) != 0) continue;
                        string name = Path.GetFileName(d);
                        stack.Push(new KeyValuePair<string, string>(d, kind != "" ? kind : name == "vfs" || name == "vfsMeta" ? name + "|" + dir : ""));
                    }
                }
                catch (IOException) { count++; }
                catch (UnauthorizedAccessException) { count++; }
            }
            return count;
        }

        /// <summary>File names on a server can make paths longer than Windows' usual limit.</summary>
        static string LongPath(string path)
        { return path.StartsWith(@"\\", StringComparison.Ordinal) ? path : @"\\?\" + Path.GetFullPath(path); }

        /// <summary>Recursive delete that removes links and junctions without following them.</summary>
        static void DeleteTree(string dir)
        {
            dir = LongPath(dir);
            if (!Directory.Exists(dir)) return;
            if ((File.GetAttributes(dir) & FileAttributes.ReparsePoint) == 0)
            {
                foreach (string f in Directory.GetFiles(dir))
                {
                    File.SetAttributes(f, FileAttributes.Normal);
                    File.Delete(f);
                }
                foreach (string d in Directory.GetDirectories(dir)) DeleteTree(d);
            }
            Directory.Delete(dir, false);
        }

        /// <summary>Deletes only the installed exe (and its renamed copies), then the folder if empty.
        /// cmd waits for this process to let go of the file. Paths go through environment variables
        /// so characters in them are not read as commands.</summary>
        static void DeleteInstalledAfterExit(SetupContext c)
        {
            if (!Directory.Exists(c.InstallDir)) return;
            var start = new ProcessStartInfo
            {
                FileName = Path.Combine(Environment.SystemDirectory, "cmd.exe"),
                Arguments = "/d /v:off /c (for /l %i in (1,1,60) do @if exist \"%CIT_EXE%\" " +
                    "(del /f /q \"%CIT_EXE%\" >nul 2>&1 & ping -n 2 127.0.0.1 >nul))" +
                    " & del /f /q \"%CIT_EXE%.old-*\" \"%CIT_EXE%.new-*\" \"%CIT_DIR%\\Citadel.previous.exe\"" +
                    " \"%CIT_DIR%\\Citadel.failed.exe\" \"%CIT_DIR%\\Citadel.download\" \"%CIT_DIR%\\update.state\"" +
                    " \"%CIT_DIR%\\update.rolledback\" >nul 2>&1 & rmdir \"%CIT_DIR%\" >nul 2>&1",
                UseShellExecute = false,
                CreateNoWindow = true,
                WorkingDirectory = Environment.SystemDirectory
            };
            start.EnvironmentVariables["CIT_EXE"] = c.InstalledExe;
            start.EnvironmentVariables["CIT_DIR"] = c.InstallDir;
            using (Process.Start(start)) { }
        }

        // ================================================================ helpers

        static Stream Resource(string name)
        {
            Stream s = Assembly.GetExecutingAssembly().GetManifestResourceStream(name);
            if (s == null) throw new InvalidOperationException("This build of Citadel is incomplete: " + name + " is missing.");
            return s;
        }

        static string Sha256(Stream s)
        {
            using (var sha = SHA256.Create())
                return BitConverter.ToString(sha.ComputeHash(s)).Replace("-", "");
        }

        static string FileSha256(string path)
        {
            using (var f = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read | FileShare.Delete, 1 << 16))
                return Sha256(f);
        }

        static string RandomName()
        {
            var bytes = new byte[16];
            using (var rng = RandomNumberGenerator.Create()) rng.GetBytes(bytes);
            return BitConverter.ToString(bytes).Replace("-", "").ToLowerInvariant();
        }

        static bool SameDir(string a, string b)
        {
            return string.Equals(Path.GetFullPath(a).TrimEnd('\\'), Path.GetFullPath(b).TrimEnd('\\'), StringComparison.OrdinalIgnoreCase);
        }

        static void TryDeleteFile(string path)
        {
            try { File.Delete(path); }
            catch (IOException) { }
            catch (UnauthorizedAccessException) { }
        }

        static void TryRemoveEmptyDir(string path)
        {
            try { if (Directory.Exists(path)) Directory.Delete(path, false); }
            catch (IOException) { }
            catch (UnauthorizedAccessException) { }
        }
    }
}
