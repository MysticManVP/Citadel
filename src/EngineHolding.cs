using System;
using System.Collections.Generic;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.RegularExpressions;

namespace Citadel
{
    /// <summary>The holding folder: only files being written, until the server has them.
    /// All access is through long-path Win32 calls that never follow links.</summary>
    static class Holding
    {
        const uint Dir = 0x10, ReadOnlyAttr = 1, Reparse = 0x400, Invalid = 0xFFFFFFFF;

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode, Pack = 4)]
        struct Found
        {
            public uint Attr; public long C, A, W; public uint SizeHigh, SizeLow, R0, R1;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)] public string Name;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 14)] public string Alt;
        }
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)] static extern IntPtr FindFirstFileW(string p, out Found f);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)] static extern bool FindNextFileW(IntPtr h, out Found f);
        [DllImport("kernel32.dll")] static extern bool FindClose(IntPtr h);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)] static extern bool DeleteFileW(string p);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)] static extern bool RemoveDirectoryW(string p);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)] static extern uint GetFileAttributesW(string p);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)] static extern bool SetFileAttributesW(string p, uint a);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)] static extern bool MoveFileExW(string a, string b, uint f);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        static extern Microsoft.Win32.SafeHandles.SafeFileHandle CreateFileW(string p, uint access, uint share, IntPtr sa, uint disp, uint flags, IntPtr t);

        static string Long(string p) { return p.StartsWith(@"\\") ? p : @"\\?\" + (p.Length < 200 ? Path.GetFullPath(p) : p.Replace('/', '\\')); }
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)] static extern bool CreateDirectoryW(string p, IntPtr sa);
        /// <summary>Inside a private folder; inherits its protection.</summary>
        static void CreateInside(string dir)
        {
            string l = Long(dir);
            if (!CreateDirectoryW(l, IntPtr.Zero) && Marshal.GetLastWin32Error() != 183) throw new IOException();
            if (!IsRealDir(l)) throw new IOException();
        }

        sealed class Entry { public string Name; public bool IsDir, IsLink; }
        /// <summary>Null when the folder could not be read.</summary>
        static List<Entry> Read(string dir)
        {
            var r = new List<Entry>();
            Found f;
            IntPtr h = FindFirstFileW(dir + @"\*", out f);
            if (h == new IntPtr(-1)) { int e = Marshal.GetLastWin32Error(); return e == 2 || e == 3 ? r : null; }
            try
            {
                do
                {
                    if (f.Name == "." || f.Name == "..") continue;
                    r.Add(new Entry { Name = f.Name, IsDir = (f.Attr & Dir) != 0, IsLink = (f.Attr & Reparse) != 0 });
                } while (FindNextFileW(h, out f));
                return Marshal.GetLastWin32Error() == 18 ? r : null;
            }
            finally { FindClose(h); }
        }
        static bool IsRealDir(string p) { uint a = GetFileAttributesW(p); return a != Invalid && (a & Dir) != 0 && (a & Reparse) == 0; }
        static void Del(string p)
        {
            if (DeleteFileW(p)) return;
            uint a = GetFileAttributesW(p);
            if (a != Invalid && (a & ReadOnlyAttr) != 0 && SetFileAttributesW(p, a & ~ReadOnlyAttr)) DeleteFileW(p);
        }

        enum Record { Missing, Damaged, Waiting, Uploaded }
        /// <summary>Reads rclone's record of a held file the way rclone does. What rclone cannot read, it treats as
        /// "nothing known" and deletes the content, so "Damaged" has to be told apart from "Waiting".</summary>
        static Record ReadRecord(string meta)
        {
            uint a = GetFileAttributesW(meta);
            if (a == Invalid) { int e = Marshal.GetLastWin32Error(); return e == 2 || e == 3 ? Record.Missing : Record.Damaged; }
            if ((a & (Dir | Reparse)) != 0) return Record.Damaged;
            for (int i = 0; ; i++)
            {
                using (var h = CreateFileW(meta, 0x80000000, 7, IntPtr.Zero, 3, 0x00200000, IntPtr.Zero))
                {
                    if (h.IsInvalid) { if (i >= 5) throw new IOException(); System.Threading.Thread.Sleep(100); continue; }
                    using (var fs = new FileStream(h, FileAccess.Read))
                    using (var r = new StreamReader(fs, new UTF8Encoding(false, true)))
                    {
                        try
                        {
                            var js = new System.Web.Script.Serialization.JavaScriptSerializer { MaxJsonLength = int.MaxValue };
                            var d = js.DeserializeObject(r.ReadToEnd()) as Dictionary<string, object>;
                            object dirty, size, parts;
                            if (d == null || !d.TryGetValue("Dirty", out dirty) || !(dirty is bool) || !d.TryGetValue("Size", out size) || !(size is int || size is long)
                                || !d.TryGetValue("Rs", out parts) || !(parts == null || parts is object[])) return Record.Damaged;
                            return (bool)dirty ? Record.Waiting : Record.Uploaded;
                        }
                        catch (ArgumentException) { return Record.Damaged; }
                        catch (InvalidOperationException) { return Record.Damaged; }
                    }
                }
            }
        }
        const string Recovered = "recovered";

        /// <summary>Creates a folder only this user and Windows itself can open, not indexed by Search.</summary>
        public static void CreatePrivate(string dir)
        {
            var me = WindowsIdentity.GetCurrent().User;
            var ds = new DirectorySecurity();
            ds.SetAccessRuleProtection(true, false);
            ds.SetOwner(me);
            foreach (var sid in new[] { me, new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null) })
                ds.AddAccessRule(new FileSystemAccessRule(sid, FileSystemRights.FullControl,
                    InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None, AccessControlType.Allow));
            if (!Directory.Exists(dir)) Directory.CreateDirectory(dir, ds);
            string l = Long(dir);
            if (!IsRealDir(l)) throw new IOException();
            Directory.SetAccessControl(dir, ds);
            uint a = GetFileAttributesW(l);
            if ((a & 0x2000) == 0 && !SetFileAttributesW(l, (a & ~Dir) | 0x2000)) throw new IOException();
        }

        static string CacheRoot { get { return Path.Combine(Paths.DataRoot, "cache"); } }

        /// <summary>One subfolder per destination, so files meant for one server can never be uploaded to another.</summary>
        public static string For(ServerConfig c)
        {
            string id = EngineTools.Sha(string.Join("\n", c.Protocol == Protocol.Sftp ? "sftp" : "ftps", c.Host.Trim().ToLowerInvariant(), c.Port.ToString(), c.User, c.RemotePath)).Substring(0, 12);
            return Path.Combine(Paths.CacheDir(c.Id), id);
        }
        public static string Prepare(ServerConfig c)
        {
            CreatePrivate(CacheRoot);
            CreateInside(Paths.CacheDir(c.Id));
            string d = For(c);
            CreateInside(d);
            return d;
        }

        /// <summary>Are there files for this server's previous address, user or folder?</summary>
        public static bool HasOthers(ServerConfig c)
        {
            var l = Read(Long(Paths.CacheDir(c.Id))); string mine = Path.GetFileName(For(c));
            return l != null && l.Exists(e => e.IsDir && e.Name != mine && e.Name != Recovered);
        }

        /// <summary>Has to run before every rclone start: rclone silently deletes held content whose record it cannot
        /// read. Such content is moved out of its reach, and not uploaded, because it may have holes.</summary>
        public static void Rescue(string serverId)
        {
            string root = Long(Paths.CacheDir(serverId)); if (!IsRealDir(root)) return;
            var ids = Read(root); if (ids == null) throw new IOException();
            foreach (var id in ids)
                if (id.IsDir && !id.IsLink && id.Name != Recovered)
                    RescueIn(root, root + "\\" + id.Name + "\\vfs", root + "\\" + id.Name + "\\vfsMeta", "");
        }
        static void RescueIn(string root, string data, string meta, string rel)
        {
            if (!IsRealDir(data)) return;
            var l = Read(data); if (l == null) throw new IOException();
            foreach (var e in l)
            {
                if (e.IsLink) continue; // Clean removes links; nothing of ours is behind them
                string r = rel == "" ? e.Name : rel + "\\" + e.Name;
                if (e.IsDir) { RescueIn(root, data + "\\" + e.Name, meta + "\\" + e.Name, r); continue; }
                var rec = ReadRecord(meta + "\\" + e.Name);
                if (rec == Record.Missing || rec == Record.Damaged) SetAside(root, data + "\\" + e.Name, meta + "\\" + e.Name, r);
            }
        }
        static void SetAside(string root, string data, string meta, string rel)
        {
            // Under "vfs" with no record, which is how the uninstaller recognises files that never reached a server.
            string to = root + "\\" + Recovered + "\\" + DateTime.UtcNow.ToString("yyyyMMdd-HHmmss") + "-" + EngineTools.RandomHex(3) + "\\vfs\\" + rel;
            MakeParents(root, to);
            if (!MoveFileExW(data, to, 8)) throw new IOException();
            Del(meta);
        }
        static void MakeParents(string root, string file)
        {
            for (int i = file.IndexOf('\\', root.Length + 1); i > 0; i = file.IndexOf('\\', i + 1)) CreateInside(file.Substring(0, i));
        }
        public static string RecoveredFolder(string serverId) { return Path.Combine(Paths.CacheDir(serverId), Recovered); }
        public static int RecoveredCount(string serverId) { return CountFiles(Long(RecoveredFolder(serverId))); }
        static int CountFiles(string d)
        {
            int n = 0; var l = IsRealDir(d) ? Read(d) : null;
            if (l != null) foreach (var e in l) if (!e.IsLink) n += e.IsDir ? CountFiles(d + "\\" + e.Name) : 1;
            return n;
        }

        /// <summary>rclone names its folder after a hash of the connection settings (which include a randomised
        /// form of the password), so waiting uploads must be moved to the name the next run will look for.</summary>
        public static void Adopt(string serverId, string holding, string leaf)
        {
            string root = Long(Paths.CacheDir(serverId)), data = Long(Path.Combine(holding, "vfs")), meta = Long(Path.Combine(holding, "vfsMeta"));
            if (!IsRealDir(data)) return;
            var list = Read(data); if (list == null) throw new IOException();
            foreach (var e in list)
            {
                if (!e.IsDir || e.IsLink || string.Equals(e.Name, leaf, StringComparison.OrdinalIgnoreCase)) continue;
                CreateInside(meta); CreateInside(data + "\\" + leaf); CreateInside(meta + "\\" + leaf);
                Merge(root, data + "\\" + e.Name, meta + "\\" + e.Name, data + "\\" + leaf, meta + "\\" + leaf, e.Name);
            }
        }
        /// <summary>Moves file by file, so a folder that already exists is no obstacle. Content goes first: if this is
        /// interrupted, it is found without a record next time and rescued.</summary>
        static void Merge(string root, string data, string meta, string toData, string toMeta, string rel)
        {
            var l = Read(data); if (l == null) throw new IOException();
            foreach (var e in l)
            {
                if (e.IsLink) continue;
                string d = data + "\\" + e.Name, m = meta + "\\" + e.Name, td = toData + "\\" + e.Name, tm = toMeta + "\\" + e.Name;
                if (e.IsDir) { CreateInside(td); CreateInside(tm); Merge(root, d, m, td, tm, rel + "\\" + e.Name); continue; }
                if (GetFileAttributesW(td) != Invalid || GetFileAttributesW(tm) != Invalid)
                {
                    if (ReadRecord(tm) != Record.Uploaded) { SetAside(root, d, m, rel + "\\" + e.Name); continue; } // two waiting versions: keep both
                    Del(td); Del(tm);
                }
                if (!MoveFileExW(d, td, 8) || !MoveFileExW(m, tm, 8)) throw new IOException();
            }
            RemoveDirectoryW(data); RemoveDirectoryW(meta);
        }

        /// <summary>Deletes everything the server already has. Returns how many files are still waiting to upload.</summary>
        public static int Clean(string serverId)
        {
            string root = Long(Paths.CacheDir(serverId));
            if (!IsRealDir(root)) return 0;
            Rescue(serverId);
            int kept = 0;
            var ids = Read(root); if (ids == null) return 0;
            foreach (var id in ids)
            {
                string p = root + "\\" + id.Name;
                if (id.IsLink) { if (id.IsDir) RemoveDirectoryW(p); else Del(p); continue; }
                if (!id.IsDir) { Del(p); continue; }
                if (id.Name == Recovered) continue; // never deleted by itself
                kept += CleanPair(p + "\\vfs", p + "\\vfsMeta");
                RemoveDirectoryW(p);
            }
            RemoveDirectoryW(root);
            return kept;
        }
        static int CleanPair(string data, string meta)
        {
            int kept = 0;
            bool hasMeta = IsRealDir(meta), hasData = IsRealDir(data);
            var dirs = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var ml = hasMeta ? Read(meta) : new List<Entry>();
            var dl = hasData ? Read(data) : new List<Entry>();
            if (ml == null || dl == null) return 1; // unreadable: keep
            foreach (var e in ml)
            {
                if (e.IsLink) { if (e.IsDir) RemoveDirectoryW(meta + "\\" + e.Name); else Del(meta + "\\" + e.Name); continue; }
                if (e.IsDir) { dirs.Add(e.Name); continue; }
                bool content = GetFileAttributesW(data + "\\" + e.Name) != Invalid;
                if (!content) Del(meta + "\\" + e.Name); // a record of nothing
                else if (ReadRecord(meta + "\\" + e.Name) == Record.Uploaded) { Del(data + "\\" + e.Name); Del(meta + "\\" + e.Name); }
                else kept++;
            }
            foreach (var e in dl)
            {
                if (e.IsLink) { if (e.IsDir) RemoveDirectoryW(data + "\\" + e.Name); else Del(data + "\\" + e.Name); continue; }
                if (e.IsDir) dirs.Add(e.Name);
                // Content without a record cannot be here: Rescue has just moved it.
            }
            foreach (string d in dirs) kept += CleanPair(data + "\\" + d, meta + "\\" + d);
            if (hasData) RemoveDirectoryW(data); // succeed only when empty
            if (hasMeta) RemoveDirectoryW(meta);
            return kept;
        }
        /// <summary>After uploads finish, rclone leaves the empty folders, whose names are information too. It
        /// recreates what it needs on the next write. Folders that are not empty cannot be removed by this call.</summary>
        public static void PruneFolders(string holding)
        {
            foreach (string kind in new[] { "vfs", "vfsMeta" })
            {
                string root = Long(Path.Combine(holding, kind));
                var l = IsRealDir(root) ? Read(root) : null;
                if (l != null) foreach (var e in l) if (e.IsDir && !e.IsLink) Prune(root + "\\" + e.Name, false);
            }
        }
        static void Prune(string dir, bool self)
        {
            var l = Read(dir); if (l == null) return;
            foreach (var e in l) if (e.IsDir && !e.IsLink) Prune(dir + "\\" + e.Name, true);
            if (self) RemoveDirectoryW(dir);
        }
        public static void CleanAll()
        {
            var l = IsRealDir(Long(CacheRoot)) ? Read(Long(CacheRoot)) : null;
            if (l != null) foreach (var e in l) if (e.IsDir && !e.IsLink) try { Clean(e.Name); } catch (IOException) { } // one bad folder must not stop the rest
            string pins = Long(Path.GetDirectoryName(Paths.HostKeyFile("x"))); // only needed while connected
            l = IsRealDir(pins) ? Read(pins) : null;
            if (l != null) foreach (var e in l) if (!e.IsDir) Del(pins + "\\" + e.Name);
        }
        /// <summary>Deletes everything, including files not uploaded. Only for an explicit user request.</summary>
        public static void DeleteAll(string dir)
        {
            string p = Long(dir);
            uint a = GetFileAttributesW(p);
            if (a == Invalid) return;
            if ((a & Reparse) == 0)
            {
                var l = Read(p);
                if (l != null) foreach (var e in l)
                        if (e.IsDir) DeleteAll(p + "\\" + e.Name); else Del(p + "\\" + e.Name);
            }
            RemoveDirectoryW(p);
        }

        /// <summary>The name rclone 1.69 gives its cache folder when settings come from the environment.</summary>
        public static string LeafName(IDictionary<string, string> settings)
        {
            var keys = new List<string>(settings.Keys); keys.Sort(StringComparer.Ordinal);
            var sb = new StringBuilder();
            foreach (string k in keys)
            {
                if (k == "type" || settings[k] == "") continue;
                if (sb.Length > 0) sb.Append(',');
                sb.Append(k).Append("='").Append(settings[k].Replace("'", "''")).Append('\'');
            }
            using (var md = MD5.Create())
                return "srv{" + Convert.ToBase64String(md.ComputeHash(Encoding.UTF8.GetBytes(sb.ToString()))).Replace('+', '-').Replace('/', '_').Substring(0, 5) + "}";
        }
    }
}
