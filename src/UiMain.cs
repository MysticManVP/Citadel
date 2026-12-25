using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Automation;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
using System.Windows.Documents;
using System.Windows.Media;
using System.Windows.Media.Animation;
using System.Windows.Shapes;

namespace Citadel
{
    sealed class TrayItem
    {
        public string Id, Name;
        public bool Connected, Enabled;
    }

    /// <summary>One server card, updated in place.</summary>
    sealed class ServerRow
    {
        public readonly Border Root;
        public readonly Button Connect, Open, Limits, Menu;
        readonly TextBlock letter, name, host, state, activity, message;
        readonly Ellipse dot;

        public ServerRow()
        {
            Root = (Border)Xaml.Load("ServerRow.xaml");
            letter = Root.Find<TextBlock>("Letter"); name = Root.Find<TextBlock>("NameText");
            host = Root.Find<TextBlock>("HostText"); state = Root.Find<TextBlock>("StateText");
            activity = Root.Find<TextBlock>("ActivityText"); message = Root.Find<TextBlock>("MessageText");
            dot = Root.Find<Ellipse>("Dot");
            Connect = Root.Find<Button>("ConnectButton"); Open = Root.Find<Button>("OpenButton");
            Limits = Root.Find<Button>("LimitsButton"); Menu = Root.Find<Button>("MenuButton");
        }

        public void Update(ServerConfig c, DriveStatus s, bool ready, bool busy, string note)
        {
            string title = Fmt.DisplayName(c);
            name.Text = title;
            name.ToolTip = title;
            host.Text = Fmt.Protocol(c.Protocol) + "  ·  " + c.User + "@" + c.Host +
                (c.Port == ServerConfig.DefaultPort(c.Protocol) ? "" : ":" + c.Port) + (c.ReadOnly ? "  ·  read-only" : "");
            host.ToolTip = host.Text;

            string drive = !string.IsNullOrEmpty(s.DriveLetter) ? s.DriveLetter : c.DriveLetter;
            letter.Text = drive.Length > 0 ? drive : "Auto";
            letter.FontSize = drive.Length > 0 ? 16 : 11;
            letter.ToolTip = drive.Length > 0 ? "Drive " + drive : "A free drive letter is picked when connecting";

            string word, brush;
            switch (s.State)
            {
                case DriveState.Connecting: word = "Connecting…"; brush = "AccentBrush"; break;
                case DriveState.Connected: word = "Connected"; brush = "OkBrush"; break;
                case DriveState.Offline: word = "Server unreachable"; brush = "WarnBrush"; break;
                case DriveState.Disconnecting: word = "Disconnecting…"; brush = "SubtleBrush"; break;
                case DriveState.Error: word = "Problem"; brush = "ErrorBrush"; break;
                default: word = "Not connected"; brush = "SubtleBrush"; break;
            }
            state.Say(word);
            dot.SetResourceReference(Shape.FillProperty, brush);

            bool live = s.State == DriveState.Connected || s.State == DriveState.Offline || s.State == DriveState.Disconnecting;
            activity.Inlines.Clear();
            if (live)
                activity.Inlines.Add(new Run("↓ " + Fmt.Speed(s.DownloadBytesPerSec) + "     ↑ " + Fmt.Speed(s.UploadBytesPerSec)));
            if (s.PendingUploads > 0)
                activity.Inlines.Add(new Run((activity.Inlines.Count > 0 ? "     " : "") + Fmt.Files(s.PendingUploads) + " waiting to upload"));
            if (s.FailedUploads > 0)
            {
                var failed = new Run((activity.Inlines.Count > 0 ? "     " : "") +
                    (s.FailedUploads == 1 ? "1 upload failed" : s.FailedUploads + " uploads failed"));
                failed.SetResourceReference(TextElement.ForegroundProperty, "ErrorBrush");
                activity.Inlines.Add(failed);
            }
            activity.Visibility = activity.Inlines.Count > 0 ? Visibility.Visible : Visibility.Collapsed;
            activity.ToolTip = s.ActiveFiles != null && s.ActiveFiles.Count > 0 ? string.Join("\n", s.ActiveFiles) : null;

            string text = note ?? s.Message;
            if (text == word) text = "";   // the state beside the dot already says it
            message.Say(text);
            message.Visibility = string.IsNullOrEmpty(text) ? Visibility.Collapsed : Visibility.Visible;
            message.SetResourceReference(TextBlock.ForegroundProperty,
                note == null && s.State == DriveState.Error ? "ErrorBrush" : "SubtleBrush");

            bool idle = s.State == DriveState.Disconnected || s.State == DriveState.Error;
            Connect.Content = s.State == DriveState.Connecting ? "Cancel" : idle ? "Connect" : "Disconnect";
            Connect.SetResourceReference(FrameworkElement.StyleProperty, idle ? (object)"Primary" : typeof(Button));
            Connect.IsEnabled = ready && s.State != DriveState.Disconnecting && (!busy || s.State == DriveState.Connecting);
            Open.Visibility = (s.State == DriveState.Connected || s.State == DriveState.Offline) && !string.IsNullOrEmpty(s.DriveLetter)
                ? Visibility.Visible : Visibility.Collapsed;
            bool limited = c.DownloadLimit > 0 || c.UploadLimit > 0;
            Limits.Content = limited ? "Limits:  ↓ " + Fmt.LimitLabel(c.DownloadLimit) + "   ↑ " + Fmt.LimitLabel(c.UploadLimit) : "Speed limits";
            Limits.IsEnabled = ready;

            AutomationProperties.SetName(Root, title + ", " + word);
            AutomationProperties.SetName(Connect, Connect.Content + " " + title);
            AutomationProperties.SetName(Open, "Open " + title + " in Explorer");
            AutomationProperties.SetName(Limits, "Speed limits for " + title);
            AutomationProperties.SetName(Menu, "More actions for " + title);
        }
    }

    /// <summary>The main window and everything the user can do from it or the tray.</summary>
    sealed partial class MainUi
    {
        public readonly Window Window;
        public TrayUi Tray;

        readonly IStore store;
        IDriveManager manager;
        readonly Dictionary<string, ServerRow> rows = new Dictionary<string, ServerRow>();
        readonly HashSet<string> busy = new HashSet<string>();
        readonly HashSet<string> watching = new HashSet<string>();   // user pressed Connect; explain a failure
        readonly Dictionary<string, string> notes = new Dictionary<string, string>();
        readonly object shutdownGate = new object();

        readonly FrameworkElement banner, emptyPanel, driverPanel, listScroll;
        readonly TextBlock bannerText, driverText;
        readonly StackPanel list;
        readonly Button add, emptyAdd, driverButton;
        bool driverMissing, quitting, disposed;

        public MainUi(IStore store, IUpdater updater)
        {
            this.store = store;
            this.updater = updater;
            Window = Xaml.LoadWindow("MainWindow.xaml");
            var r = (FrameworkElement)Window.Content;
            banner = r.Find<FrameworkElement>("Banner"); bannerText = r.Find<TextBlock>("BannerText");
            emptyPanel = r.Find<FrameworkElement>("EmptyPanel"); driverPanel = r.Find<FrameworkElement>("DriverPanel");
            listScroll = r.Find<FrameworkElement>("ListScroll"); list = r.Find<StackPanel>("List");
            driverText = r.Find<TextBlock>("DriverText");
            add = r.Find<Button>("AddButton"); emptyAdd = r.Find<Button>("EmptyAddButton"); driverButton = r.Find<Button>("DriverButton");

            add.Click += async delegate { await Add(); };
            emptyAdd.Click += async delegate { await Add(); };
            r.Find<Button>("SettingsButton").Click += delegate { Settings(); };
            driverButton.Click += async delegate { await InstallDriver(); };
            SettingsDialog.Link(r.Find<Button>("DriverLink"));
            Window.Closing += OnClosing;
            Window.StateChanged += OnStateChanged;
            InitUpdates(r);
            Rebuild();
        }

        // ----- startup and shutdown -----

        public async void Start(bool hidden, string problem, Resume resume)
        {
            bool autoStart = store.Settings.StartWithWindows;
            await Task.Run(delegate
            {
                try { Setup.ExtractEngine(); }
                catch (Exception ex) { Log.Write("engine-extract", ex); problem = "The file engine could not be prepared. " + ex.Message; }
                problem = Try("auto-start", "Start with Windows could not be set.", delegate { Setup.SetAutoStart(autoStart); }) ?? problem;
            });
            if (quitting) return;
            if (problem != null) ShowBanner(problem);
            StartUpdateChecks();   // also when the engine does not start: a new version may be the cure
            try { SetManager(new DriveManager(store.Settings), !Setup.DriverInstalled()); }
            catch (Exception ex)
            {
                Log.Write("engine-start", ex);
                ShowBanner("Citadel could not start its file engine.");
                ShowWindow();
                return;
            }
            if (driverMissing) { if (hidden) ShowWindow(); }
            else await ConnectStartupServers(resume == null ? null : resume.Connected);
        }

        /// <summary>Returns null, or the message to show. The exception's own text is not shown or logged.</summary>
        static string Try(string category, string message, Action action)
        {
            try { action(); return null; }
            catch (Exception ex) { Log.Write(category, ex); return message; }
        }

        public void SetManager(IDriveManager m, bool noDriver)
        {
            manager = m;
            driverMissing = noDriver;
            m.StatusChanged += delegate(string id, DriveStatus s)
            {
                Window.Dispatcher.BeginInvoke(new Action(delegate { OnStatus(id, s); }));
            };
            Rebuild();
        }

        public void ShowBanner(string text)
        {
            banner.Visibility = Visibility.Visible;
            bannerText.Say(text);
        }

        /// <summary>only: the servers that were connected before an update; null for a normal start.</summary>
        async Task ConnectStartupServers(ICollection<string> only = null)
        {
            var tasks = new List<Task>();
            foreach (var c in store.Servers.ToArray())
            {
                if (only == null ? !c.ConnectAtStart : !only.Contains(c.Id)) continue;
                if (c.Protocol == Protocol.Sftp && string.IsNullOrEmpty(c.PinnedHostKeys))
                {
                    notes[c.Id] = "Press Connect to check this server's identity the first time.";
                    Update(c.Id);
                    continue;
                }
                tasks.Add(manager.ConnectAsync(c.Clone()));
            }
            await Task.WhenAll(tasks);
        }

        async Task InstallDriver()
        {
            driverButton.IsEnabled = false;
            driverText.Text = "Waiting for Windows to finish…";
            bool ok = false;
            string problem = "Setup did not finish. Press Finish setup to try again, and choose Yes when Windows asks.";
            try { ok = await Setup.InstallDriverAsync() && Setup.DriverInstalled(); }
            catch (Exception ex) { Log.Write("driver-install", ex); problem = ex.Message; }
            driverButton.IsEnabled = true;
            if (!ok)
            {
                driverText.Text = problem;
                return;
            }
            driverText.Text = "";
            driverMissing = false;
            Rebuild();
            await ConnectStartupServers();
        }

        public void ShowWindow()
        {
            if (quitting) return;
            Window.Show();
            if (Window.WindowState == WindowState.Minimized) Window.WindowState = stateBeforeMinimize;
            Window.Activate();
            Window.Topmost = true;
            Window.Topmost = false;
        }

        void OnClosing(object sender, CancelEventArgs e)
        {
            if (quitting) return;
            e.Cancel = true;
            if (!store.Settings.CloseToTray)
            {
                Window.Dispatcher.BeginInvoke(new Action(Quit));
                return;
            }
            HideToTray();
        }

        WindowState stateBeforeMinimize = WindowState.Normal;

        void OnStateChanged(object sender, EventArgs e)
        {
            if (Window.WindowState != WindowState.Minimized) { stateBeforeMinimize = Window.WindowState; return; }
            // With a dialog open, minimise normally so the dialog isn't stranded out of sight.
            if (quitting || !store.Settings.CloseToTray || Window.OwnedWindows.Count > 0) return;
            HideToTray();
        }

        void HideToTray()
        {
            Window.Hide();
            string told = System.IO.Path.Combine(Paths.DataRoot, "tray-told");
            if (Tray != null && !File.Exists(told))
            {
                Tray.Notify("Citadel is still running", "Your drives stay connected. Use this icon to open Citadel or quit.");
                Try("tray-notice", "", delegate { Directory.CreateDirectory(Paths.DataRoot); File.WriteAllText(told, ""); });
            }
        }

        public async void Quit()
        {
            if (quitting) return;
            int pending = 0;
            if (manager != null)
                foreach (var c in store.Servers) pending += Unsent(manager.GetStatus(c.Id));
            if (pending > 0 && !MessageDialog.Ask(Window, "Quit Citadel?",
                Fmt.Files(pending) + " waiting to upload. Citadel holds on to these and sends them the next time you connect.",
                "Quit", "Keep running"))
                return;
            quitting = true;
            Window.Hide();
            if (Tray != null) Tray.Dispose();
            var closing = Task.Run(new Action(ShutDownNow));
            await Task.WhenAny(closing, Task.Delay(20000));
            Application.Current.Shutdown();
        }

        /// <summary>Unmounts everything. Safe to call more than once.</summary>
        public void ShutDownNow()
        {
            quitting = true;
            lock (shutdownGate)
            {
                if (disposed) return;
                disposed = true;
                if (manager != null) Try("shutdown", "", manager.Dispose);
            }
        }

        // ----- rows -----

        const string NotSaved = "Your last change could not be saved on this PC, so it will be gone after a restart. Check free disk space, then change something again.";

        void SaveServers()
        {
            try
            {
                store.Save();
                if (bannerText.Text == NotSaved) banner.Visibility = Visibility.Collapsed;
            }
            catch (Exception ex) { Log.Write("save", ex); ShowBanner(NotSaved); }
        }

        ServerConfig Server(string id) { return store.Servers.Find(c => c.Id == id); }

        /// <summary>A failed upload stays in the queue, so it is already part of PendingUploads.</summary>
        static int Unsent(DriveStatus s) { return s == null ? 0 : Math.Max(s.PendingUploads, s.FailedUploads); }

        /// <summary>Files held on this PC for a server, also when it has not been connected since the start.</summary>
        Task<int> Held(string id) { return Task.Run(() => Setup.PendingIn(Paths.CacheDir(id))); }

        DriveStatus Status(string id) { return (manager == null ? null : manager.GetStatus(id)) ?? new DriveStatus(); }

        public void Rebuild()
        {
            list.Children.Clear();
            var old = new Dictionary<string, ServerRow>(rows);
            rows.Clear();
            foreach (var c in store.Servers)
            {
                ServerRow row;
                if (!old.TryGetValue(c.Id, out row)) { row = CreateRow(c.Id); Appear(row.Root); }
                rows[c.Id] = row;
                list.Children.Add(row.Root);
                Update(c.Id);
            }
            bool ready = manager != null;
            driverPanel.Visibility = driverMissing ? Visibility.Visible : Visibility.Collapsed;
            emptyPanel.Visibility = !driverMissing && rows.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
            listScroll.Visibility = !driverMissing && rows.Count > 0 ? Visibility.Visible : Visibility.Collapsed;
            add.Visibility = !driverMissing && rows.Count > 0 ? Visibility.Visible : Visibility.Collapsed;
            add.IsEnabled = emptyAdd.IsEnabled = ready;
        }

        static void Appear(FrameworkElement card)
        {
            if (!Theme.Animate) return;
            var time = new Duration(TimeSpan.FromMilliseconds(200));
            var ease = new CubicEase { EasingMode = EasingMode.EaseOut };
            var shift = new TranslateTransform();
            card.RenderTransform = shift;
            card.BeginAnimation(UIElement.OpacityProperty, new DoubleAnimation(0, 1, time));
            shift.BeginAnimation(TranslateTransform.YProperty, new DoubleAnimation(8, 0, time) { EasingFunction = ease });
        }

        ServerRow CreateRow(string id)
        {
            var row = new ServerRow();
            row.Connect.Click += async delegate { await Toggle(id); };
            row.Open.Click += delegate { OpenInExplorer(id); };
            row.Limits.Click += async delegate { await Limits(id); };
            row.Menu.Click += delegate { OpenMenu(row.Menu, id); };
            return row;
        }

        public ServerRow Row(string id) { return rows[id]; }

        void Update(string id)
        {
            ServerRow row;
            var c = Server(id);
            if (c == null || !rows.TryGetValue(id, out row)) return;
            string note;
            notes.TryGetValue(id, out note);
            row.Update(c, Status(id), manager != null, busy.Contains(id), note);
        }

        async void OnStatus(string id, DriveStatus s)
        {
            if (s.State != DriveState.Disconnected) notes.Remove(id);
            Update(id);
            if (!watching.Contains(id)) return;
            if (s.State == DriveState.Connected) watching.Remove(id);
            else if (s.State == DriveState.Error)
            {
                watching.Remove(id);
                await Explain(id);
            }
        }

        public ContextMenu OpenMenu(Button button, string id)
        {
            var s = Status(id);
            bool ready = manager != null && !busy.Contains(id);
            var menu = new ContextMenu { PlacementTarget = button, Placement = PlacementMode.Bottom };
            menu.Items.Add(Item("_Edit…", ready, async delegate { await Edit(id); }));
            menu.Items.Add(Item("Re_fresh", ready && s.State == DriveState.Connected, async delegate { await manager.RefreshAsync(id); }));
            menu.Items.Add(Item("_Speed limits…", ready, async delegate { await Limits(id); }));
            menu.Items.Add(Item("_Remove…", ready, async delegate { await Remove(id); }));
            menu.IsOpen = true;
            return menu;
        }

        static MenuItem Item(string header, bool enabled, RoutedEventHandler click)
        {
            var i = new MenuItem { Header = header, IsEnabled = enabled };
            i.Click += click;
            return i;
        }

        // ----- tray -----

        public List<TrayItem> TrayItems()
        {
            var items = new List<TrayItem>();
            foreach (var c in store.Servers)
            {
                var state = Status(c.Id).State;
                items.Add(new TrayItem
                {
                    Id = c.Id,
                    Name = Fmt.DisplayName(c),
                    Connected = state != DriveState.Disconnected && state != DriveState.Error,
                    Enabled = manager != null && !driverMissing && !busy.Contains(c.Id) && state != DriveState.Disconnecting
                });
            }
            return items;
        }

        public void ToggleFromTray(string id)
        {
            Window.Dispatcher.BeginInvoke(new Action(async delegate { await Toggle(id); }));
        }

        // ----- actions -----

        async Task Toggle(string id)
        {
            var state = Status(id).State;
            if (state == DriveState.Disconnected || state == DriveState.Error) await Connect(id);
            else await Disconnect(id, state == DriveState.Connecting);
        }

        async Task Connect(string id)
        {
            var c = Server(id);
            if (c == null || manager == null || driverMissing || !busy.Add(id)) return;
            notes.Remove(id);
            try
            {
                if (c.Protocol == Protocol.Sftp && string.IsNullOrEmpty(c.PinnedHostKeys))
                {
                    notes[id] = "Checking the server…";
                    Update(id);
                    var r = await MessageDialog.Identify(manager, c);
                    notes.Remove(id);
                    if (Server(id) != c) return;
                    if (string.IsNullOrEmpty(r.HostKeys))
                    {
                        notes[id] = string.IsNullOrEmpty(r.Message) ? "Could not connect to the server." : r.Message;
                        return;
                    }
                    if (!MessageDialog.TrustNewServer(Window, c, r)) return;
                    c.PinnedHostKeys = r.HostKeys;
                    c.ServerBanner = r.ServerBanner;
                    SaveServers();
                }
                watching.Add(id);
                Update(id);
                await manager.ConnectAsync(c.Clone());
            }
            finally
            {
                busy.Remove(id);
                Update(id);
            }
        }

        /// <summary>A connect the user asked for failed: offer the fix if there is one.</summary>
        async Task Explain(string id)
        {
            var c = Server(id);
            if (c == null) return;
            // Without the password: a refused login must not be repeated, or the account may get locked.
            var r = await MessageDialog.Identify(manager, c);
            if (Server(id) != c) return;
            if (r.HostKeyChanged)
            {
                if (!MessageDialog.TrustChangedServer(Window, c, r)) return;
                c.PinnedHostKeys = r.HostKeys;
                c.ServerBanner = r.ServerBanner;
            }
            else if (!MessageDialog.IsCertificateProblem(c, r) || !MessageDialog.AcceptCertificate(Window, c, r)) return;
            SaveServers();
            await manager.DisconnectAsync(id);
            await Connect(id);
        }

        async Task Disconnect(string id, bool cancelling)
        {
            var c = Server(id);
            if (c == null || manager == null) return;
            if (cancelling)   // Cancel works even while the connect call is still running
            {
                watching.Remove(id);
                await manager.DisconnectAsync(id);
                return;
            }
            if (busy.Contains(id)) return;
            int pending = Unsent(Status(id));
            if (pending > 0 && !MessageDialog.Ask(Window, "Disconnect " + Fmt.DisplayName(c) + "?",
                Fmt.Files(pending) + " waiting to upload. Citadel holds on to these and sends them the next time you connect.",
                "Disconnect", "Stay connected"))
                return;
            busy.Add(id);
            watching.Remove(id);
            try
            {
                Update(id);
                await manager.DisconnectAsync(id);
            }
            finally
            {
                busy.Remove(id);
                Update(id);
            }
        }

        void OpenInExplorer(string id)
        {
            string letter = Status(id).DriveLetter;
            if (string.IsNullOrEmpty(letter)) return;
            try { Process.Start(System.IO.Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "explorer.exe"), letter + "\\"); }
            catch (Win32Exception ex) { Log.Write("open-explorer", ex); }
        }

        async Task Add()
        {
            if (manager == null || driverMissing) return;
            var d = new ServerDialog(Window, null, manager, store.Servers);
            d.Window.ShowDialog();
            if (d.Result == null) return;
            store.Servers.Add(d.Result);
            SaveServers();
            Rebuild();
            if (d.Verified) await Connect(d.Result.Id);
        }

        async Task Edit(string id)
        {
            var old = Server(id);
            if (old == null || busy.Contains(id)) return;
            var d = new ServerDialog(Window, old, manager, store.Servers);
            d.Window.ShowDialog();
            var c = d.Result;
            if (c == null || Server(id) != old) return;

            int held = Math.Max(Unsent(Status(id)), await Held(id));
            if (Server(id) != old) return;
            var s = Status(id);
            bool moved = old.Protocol != c.Protocol || old.Host != c.Host || old.Port != c.Port
                || old.User != c.User || old.RemotePath != c.RemotePath;
            if (moved && held > 0 && !MessageDialog.Ask(Window, "Uploads are still waiting",
                Fmt.Files(held) + " waiting to upload to the current address and folder. After this change they stay on this PC, unsent, " +
                "until you change these settings back.",
                "Save changes", "Cancel", null, true))
                return;

            store.Servers[store.Servers.IndexOf(old)] = c;
            SaveServers();
            Update(id);
            if (OnlyLimitsDiffer(old, c))
            {
                if (old.DownloadLimit != c.DownloadLimit || old.UploadLimit != c.UploadLimit)
                    await manager.SetLimitsAsync(id, c.DownloadLimit, c.UploadLimit);
                return;
            }
            if (s.State == DriveState.Disconnected) return;
            busy.Add(id);
            watching.Remove(id);
            try { await manager.DisconnectAsync(id); }
            finally { busy.Remove(id); }
            await Connect(id);
        }

        static bool OnlyLimitsDiffer(ServerConfig a, ServerConfig b)
        {
            foreach (var f in typeof(ServerConfig).GetFields())
            {
                if (f.IsStatic || f.Name == "DownloadLimit" || f.Name == "UploadLimit" || f.Name == "ServerBanner") continue;
                if (!object.Equals(f.GetValue(a), f.GetValue(b))) return false;
            }
            return true;
        }

        async Task Limits(string id)
        {
            var c = Server(id);
            if (c == null || manager == null) return;
            var d = new LimitsDialog(Window, c);
            d.Window.ShowDialog();
            if (!d.Applied || Server(id) != c) return;
            c.DownloadLimit = d.Download;
            c.UploadLimit = d.Upload;
            SaveServers();
            Update(id);
            await manager.SetLimitsAsync(id, d.Download, d.Upload);
        }

        async Task Remove(string id)
        {
            var c = Server(id);
            if (c == null || manager == null || busy.Contains(id)) return;
            int unsent = Math.Max(Unsent(Status(id)), await Held(id));
            if (Server(id) != c || busy.Contains(id)) return;
            string body = unsent > 0 ? LostFiles(unsent)
                : "The drive and saved password are removed from this PC. Files on the server are not touched.";
            if (!MessageDialog.Ask(Window, "Remove " + Fmt.DisplayName(c) + "?", body,
                unsent > 0 ? "Remove and lose them" : "Remove", "Keep it", null, true)) return;
            if (Server(id) != c || !busy.Add(id)) return;
            watching.Remove(id);
            try
            {
                Update(id);
                await manager.DisconnectAsync(id);
                // A program may have saved something since the question was asked.
                int now = await Held(id);
                if (now > unsent && !MessageDialog.Ask(Window, "Remove " + Fmt.DisplayName(c) + "?", LostFiles(now),
                    "Remove and lose them", "Keep it", null, true)) return;
                await Task.Run(delegate
                {
                    Try("delete-cache", "", delegate { manager.DeleteCache(id); });
                    Try("delete-key", "", delegate
                    {
                        if (File.Exists(Paths.HostKeyFile(id))) File.Delete(Paths.HostKeyFile(id));
                    });
                });
                store.Servers.RemoveAll(x => x.Id == id);
                SaveServers();
                notes.Remove(id);
            }
            finally
            {
                busy.Remove(id);
                Rebuild();
            }
        }

        static string LostFiles(int n)
        { return Fmt.Files(n) + " waiting to upload. If you remove this server, " + (n == 1 ? "it" : "they") + " will be lost."; }

        void Settings()
        {
            var d = new SettingsDialog(Window, store.Settings,
                updater != null && updater.Configured ? CheckNow : (Func<Task<string>>)null);
            d.Window.ShowDialog();
            if (!d.Saved) return;
            SaveServers();
            bool auto = store.Settings.StartWithWindows;
            string problem = Try("auto-start", "Start with Windows could not be set.", delegate { Setup.SetAutoStart(auto); });
            if (problem != null) ShowBanner(problem);
            if (manager != null) manager.ApplySettings(store.Settings);
        }
    }
}
