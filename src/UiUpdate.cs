using System;
using System.Collections.Generic;
using System.IO;
using System.Threading;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Threading;

namespace Citadel
{
    /// <summary>What to bring back after an update restarts the app. Holds only tray/window and the
    /// random server ids, never names or addresses.</summary>
    sealed class Resume
    {
        public bool Tray;
        public readonly List<string> Connected = new List<string>();

        static string File_ { get { return Path.Combine(Paths.DataRoot, "resume"); } }

        /// <summary>Written moments ago, by a version that is restarting itself.</summary>
        public static bool Pending
        {
            get { return File.Exists(File_) && (DateTime.UtcNow - File.GetLastWriteTimeUtc(File_)).TotalMinutes < 10; }
        }

        public void Save()
        {
            var lines = new List<string> { Tray ? "tray" : "window" };
            lines.AddRange(Connected);
            Directory.CreateDirectory(Paths.DataRoot);
            File.WriteAllLines(File_, lines);
        }

        public static void Discard()
        {
            try { File.Delete(File_); }
            catch (IOException ex) { Log.Write("resume-delete", ex); }
            catch (UnauthorizedAccessException ex) { Log.Write("resume-delete", ex); }
        }

        /// <summary>Reads once. Null on a normal start.</summary>
        public static Resume Take()
        {
            Resume r = null;
            try
            {
                if (Pending)
                {
                    var lines = File.ReadAllLines(File_);
                    if (lines.Length > 0)
                    {
                        r = new Resume { Tray = lines[0] == "tray" };
                        for (int i = 1; i < lines.Length; i++) r.Connected.Add(lines[i]);
                    }
                }
                if (File.Exists(File_)) Discard();
            }
            catch (IOException ex) { Log.Write("resume-read", ex); }
            catch (UnauthorizedAccessException ex) { Log.Write("resume-read", ex); }
            return r;
        }
    }

    sealed partial class MainUi
    {
        enum UpdateStep { Hidden, Offered, Downloading, Waiting, Installing }

        readonly IUpdater updater;
        FrameworkElement updatePanel;
        TextBlock updateTitle, updateText;
        ProgressBar updateProgress;
        Button updateButton, laterButton;
        UpdateInfo offered;
        UpdateStep step;
        CancellationTokenSource updateCancel;
        DispatcherTimer updateTimer;
        TaskCompletionSource<bool> waitDone;   // "Update now" or "Cancel" while waiting for uploads

        const string UpdateFailed = "The update could not be installed. Try again later.";

        void InitUpdates(FrameworkElement r)
        {
            updatePanel = r.Find<FrameworkElement>("UpdatePanel");
            updateTitle = r.Find<TextBlock>("UpdateTitle");
            updateText = r.Find<TextBlock>("UpdateText");
            updateProgress = r.Find<ProgressBar>("UpdateProgress");
            updateButton = r.Find<Button>("UpdateButton");
            laterButton = r.Find<Button>("LaterButton");
            updateButton.Click += async delegate
            {
                if (step == UpdateStep.Waiting) waitDone.TrySetResult(true);
                else if (step == UpdateStep.Offered) await InstallUpdate();
            };
            laterButton.Click += delegate
            {
                if (step == UpdateStep.Downloading) updateCancel.Cancel();
                else if (step == UpdateStep.Waiting) waitDone.TrySetResult(false);
                else ShowUpdate(UpdateStep.Hidden, null);
            };
        }

        /// <summary>Shortly after start, then hourly; each time it checks only if a day has passed.</summary>
        void StartUpdateChecks()
        {
            if (updater == null || !updater.Configured) return;
            updateTimer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(30) };
            updateTimer.Tick += async delegate
            {
                updateTimer.Interval = TimeSpan.FromHours(1);
                await AutomaticCheck();
            };
            updateTimer.Start();
        }

        public async Task AutomaticCheck()
        {
            if (quitting || step != UpdateStep.Hidden || !store.Settings.AutoCheckUpdates) return;
            try
            {
                if (!Updater.AutoCheckDue()) return;
                var found = await updater.CheckAsync();
                if (found != null && step == UpdateStep.Hidden) Offer(found);
            }
            catch (Exception ex) { Log.Write("update-check", ex); }   // silent: nobody asked
        }

        /// <summary>The "Check now" button. Returns the line to show under it.</summary>
        async Task<string> CheckNow()
        {
            try
            {
                var found = await updater.CheckAsync();
                if (found == null) return "You have the latest version.";
                if (step == UpdateStep.Hidden || step == UpdateStep.Offered) Offer(found);
                return "Version " + found.Version + " is available. Close Settings to install it.";
            }
            catch (UpdateException ex) { return ex.Message; }
            catch (Exception ex) { Log.Write("update-check", ex); return "Could not check for updates. Try again later."; }
        }

        void Offer(UpdateInfo found)
        {
            offered = found;
            ShowUpdate(UpdateStep.Offered, found.Notes);
        }

        void ShowUpdate(UpdateStep now, string text)
        {
            step = now;
            updatePanel.Visibility = now == UpdateStep.Hidden ? Visibility.Collapsed : Visibility.Visible;
            if (now == UpdateStep.Hidden) return;
            updateTitle.Say(
                now == UpdateStep.Downloading ? "Downloading version " + offered.Version + "…" :
                now == UpdateStep.Waiting ? "Waiting for uploads to finish…" :
                now == UpdateStep.Installing ? "Installing version " + offered.Version + "…" :
                "Version " + offered.Version + " is available");
            updateText.Text = text ?? "";
            updateText.Visibility = string.IsNullOrEmpty(text) ? Visibility.Collapsed : Visibility.Visible;
            updateProgress.Visibility = now == UpdateStep.Downloading ? Visibility.Visible : Visibility.Collapsed;
            updateButton.Visibility = now == UpdateStep.Offered || now == UpdateStep.Waiting ? Visibility.Visible : Visibility.Collapsed;
            updateButton.Content = now == UpdateStep.Waiting ? "Update now" : "Update";
            laterButton.Visibility = now == UpdateStep.Installing ? Visibility.Collapsed : Visibility.Visible;
            laterButton.Content = now == UpdateStep.Offered ? "Later" : "Cancel";
        }

        int Waiting()
        {
            int n = 0;
            foreach (var c in store.Servers) n += Status(c.Id).PendingUploads;
            return n;
        }

        async Task InstallUpdate()
        {
            var update = offered;
            try
            {
                updateProgress.Value = 0;
                ShowUpdate(UpdateStep.Downloading, update.Notes);
                updateCancel = new CancellationTokenSource();
                using (updateCancel)
                    await updater.DownloadAsync(update, new Progress<double>(p => updateProgress.Value = p), updateCancel.Token);
                if (manager != null && Waiting() > 0 && !await ReadyDespiteUploads())
                {
                    Offer(update);
                    return;
                }
                if (quitting) return;
                ShowUpdate(UpdateStep.Installing, "Your drives reconnect in a moment.");
                await Restart(update);
            }
            catch (OperationCanceledException) { Offer(update); }
            catch (UpdateException ex) { Offer(update); updateText.Text = ex.Message; updateText.Visibility = Visibility.Visible; }
            catch (Exception ex)
            {
                Log.Write("update", ex);
                Offer(update);
                updateText.Text = UpdateFailed;
                updateText.Visibility = Visibility.Visible;
            }
        }

        /// <summary>Uploads are pending: wait for them, or go on now. False if the user cancels.</summary>
        async Task<bool> ReadyDespiteUploads()
        {
            if (MessageDialog.Ask(Window, "Files are still waiting to upload",
                Fmt.Files(Waiting()) + " waiting to upload. Updating now is safe: they resume afterwards.",
                "Update now", "Wait for them", null, true))
                return true;
            waitDone = new TaskCompletionSource<bool>();
            ShowUpdate(UpdateStep.Waiting, Fmt.Files(Waiting()) + " left.");
            while (Waiting() > 0)
            {
                if (await Task.WhenAny(waitDone.Task, Task.Delay(500)) == waitDone.Task) return await waitDone.Task;
                updateText.Text = Fmt.Files(Waiting()) + " left.";
            }
            return true;
        }

        async Task Restart(UpdateInfo update)
        {
            var resume = new Resume { Tray = !Window.IsVisible };
            if (manager != null)
                foreach (var c in store.Servers)
                {
                    var state = Status(c.Id).State;
                    if (state != DriveState.Disconnected && state != DriveState.Error) resume.Connected.Add(c.Id);
                }
            try
            {
                watching.Clear();
                var closing = new List<Task>();
                foreach (var id in resume.Connected) closing.Add(manager.DisconnectAsync(id));
                await Task.WhenAll(closing);
                resume.Save();
                await Task.Run(delegate { updater.ApplyAndRestart(update); });   // reads the whole program back
            }
            catch
            {
                Resume.Discard();
                foreach (var id in resume.Connected) await Connect(id);
                throw;
            }
            // The new version starts once this process has gone: leave at once.
            quitting = true;
            if (Tray != null) Tray.Dispose();
            ShutDownNow();
            Application.Current.Shutdown();
        }
    }
}
