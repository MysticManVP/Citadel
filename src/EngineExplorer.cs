using System;
using System.Collections.Generic;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Threading;

namespace Citadel
{
    /// <summary>Finds folders that are open in File Explorer right now, on its own thread, so that a stuck
    /// Explorer can only ever delay this thread.</summary>
    sealed class ExplorerWatch : IDisposable
    {
        [DllImport("shell32.dll", CharSet = CharSet.Unicode)] static extern void SHChangeNotify(int ev, uint flags, string a, IntPtr b);
        readonly Action<List<string>> _seen; readonly Func<int> _seconds; readonly Func<bool> _needed;
        readonly ManualResetEvent _stop = new ManualResetEvent(false);

        public ExplorerWatch(Func<bool> needed, Func<int> seconds, Action<List<string>> seen)
        {
            _needed = needed; _seconds = seconds; _seen = seen;
            var t = new Thread(Run) { IsBackground = true, Name = "ExplorerWatch" };
            t.SetApartmentState(ApartmentState.STA);
            t.Start();
        }
        public void Dispose() { _stop.Set(); }

        static object Get(object o, string name, params object[] a)
        { return o.GetType().InvokeMember(name, BindingFlags.GetProperty | BindingFlags.InvokeMethod, null, o, a); }

        void Run()
        {
            object shell = null;
            while (!_stop.WaitOne(Math.Max(1, _seconds()) * 1000))
            {
                if (!_needed()) continue;
                try
                {
                    if (shell == null) shell = Activator.CreateInstance(Type.GetTypeFromProgID("Shell.Application"));
                    var found = new List<string>();
                    object windows = Get(shell, "Windows");
                    try
                    {
                        int n = Convert.ToInt32(Get(windows, "Count"));
                        for (int i = 0; i < n; i++)
                        {
                            object w = null;
                            try
                            {
                                w = Get(windows, "Item", i);
                                string url = w == null ? null : Get(w, "LocationURL") as string;
                                Uri u;
                                if (!string.IsNullOrEmpty(url) && url.StartsWith("file:", StringComparison.OrdinalIgnoreCase) && Uri.TryCreate(url, UriKind.Absolute, out u))
                                    found.Add(u.LocalPath);
                            }
                            catch (Exception) { } // window closed meanwhile
                            finally { if (w != null && Marshal.IsComObject(w)) Marshal.ReleaseComObject(w); }
                        }
                    }
                    finally { if (Marshal.IsComObject(windows)) Marshal.ReleaseComObject(windows); }
                    _seen(found);
                }
                catch (Exception) { shell = null; } // Explorer restarted
            }
        }
        const uint PathW = 5, NoWait = 0x3000;
        public static void FolderChanged(string path) { SHChangeNotify(0x1000, PathW | NoWait, path, IntPtr.Zero); }
        public static void DriveAdded(string root) { SHChangeNotify(0x100, PathW | NoWait, root, IntPtr.Zero); }
        /// <summary>Takes a closed drive out of Explorer. Only works once the letter is really gone, and only if Explorer
        /// is given time to look: otherwise it keeps showing the drive with a red cross until the next sign-in.</summary>
        public static void DriveRemoved(string root)
        {
            for (int i = 0; i < 30 && EngineTools.LetterExists(root[0]); i++) Thread.Sleep(100);
            if (EngineTools.LetterExists(root[0])) return;
            var t = new Thread(() => SHChangeNotify(0x80, PathW | 0x1000, root, IntPtr.Zero)) { IsBackground = true };
            t.Start(); t.Join(3000); // an Explorer that hangs must not hang Citadel
        }

        const string Labels = @"Software\Microsoft\Windows\CurrentVersion\Explorer\MountPoints2", Ours = "##Citadel#";
        /// <summary>Explorer writes down the name of every network drive it has shown. Null: of all of ours.</summary>
        public static void ForgetName(string name)
        {
            try
            {
                using (var k = Microsoft.Win32.Registry.CurrentUser.OpenSubKey(Labels, true))
                    if (k != null)
                        foreach (string n in k.GetSubKeyNames())
                            if (name == null ? n.StartsWith(Ours, StringComparison.OrdinalIgnoreCase) : n.Equals(Ours + name, StringComparison.OrdinalIgnoreCase))
                                k.DeleteSubKeyTree(n, false);
            }
            catch (Exception) { }
        }
    }
}
