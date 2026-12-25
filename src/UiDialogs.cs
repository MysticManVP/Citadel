using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Automation;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Threading;

namespace Citadel
{
    static class MessageDialog
    {
        /// <summary>yes == null gives a single close button. With danger, the safe choice is the default.</summary>
        public static Window Create(Window owner, string title, string body, string yes, string no,
                                    string detail, bool danger, Action onYes)
        {
            var w = Xaml.LoadWindow("MessageDialog.xaml");
            Xaml.SetOwner(w, owner);
            var root = (FrameworkElement)w.Content;
            root.Find<TextBlock>("TitleText").Text = title;
            root.Find<TextBlock>("BodyText").Text = body;
            var d = root.Find<TextBox>("DetailBox");
            if (!string.IsNullOrEmpty(detail)) { d.Text = detail; d.Visibility = Visibility.Visible; }
            var yesButton = root.Find<Button>("YesButton");
            var noButton = root.Find<Button>("NoButton");
            noButton.Content = no;
            if (yes == null) yesButton.Visibility = Visibility.Collapsed;
            else yesButton.Content = yes;
            var primary = yes == null || danger ? noButton : yesButton;
            primary.SetResourceReference(FrameworkElement.StyleProperty, "Primary");
            primary.IsDefault = true;
            if (danger) yesButton.SetResourceReference(FrameworkElement.StyleProperty, "Danger");
            yesButton.Click += delegate { if (onYes != null) onYes(); w.Close(); };
            noButton.Click += delegate { w.Close(); };
            w.Loaded += delegate { primary.Focus(); };
            return w;
        }

        public static bool Ask(Window owner, string title, string body, string yes, string no,
                               string detail = null, bool danger = false)
        {
            bool answer = false;
            Create(owner, title, body, yes, no, detail, danger, delegate { answer = true; }).ShowDialog();
            return answer;
        }

        /// <summary>Asks a server who it is without logging in: with no password in the settings the engine reads
        /// the host key or certificate and stops there. The answer's Ok is therefore false; look at HostKeys,
        /// HostKeyChanged and the certificate fields.</summary>
        public static Task<TestResult> Identify(IDriveManager manager, ServerConfig cfg)
        {
            var c = cfg.Clone();
            c.Auth = AuthKind.Password;
            c.Password = c.KeyFile = c.KeyPassphrase = "";
            return manager.TestAsync(c);
        }

        public static bool TrustNewServer(Window owner, ServerConfig cfg, TestResult r)
        {
            return Ask(owner, "Trust this server?",
                "This is the first connection to " + cfg.Host + ". It identifies itself with the fingerprint below. " +
                "If your provider gave you a fingerprint, check that they match.",
                "Trust and continue", "Cancel", r.Fingerprint);
        }

        public static bool TrustChangedServer(Window owner, ServerConfig cfg, TestResult r)
        {
            return Ask(owner, "Warning: this server's identity has changed",
                cfg.Host + " is not presenting the key you trusted before. Someone may be intercepting your connection, " +
                "or the server may have been reinstalled.\n\nDo not continue unless you know why it changed. New fingerprint:",
                "Trust the new key", "Don't connect", r.Fingerprint, true);
        }

        public static bool TrustNewCertificate(Window owner, ServerConfig cfg, TestResult r)
        {
            return Ask(owner, "Windows does not trust this certificate",
                cfg.Host + " uses a certificate Windows cannot verify. This is common for home and self-hosted servers, " +
                "but someone on the network could also be posing as the server to read your password.\n\n" +
                "Only continue if this fingerprint matches your server's. Citadel will then accept this certificate and no other.",
                "Trust this certificate", "Cancel", r.CertificateFingerprint, true);
        }

        public static bool TrustChangedCertificate(Window owner, ServerConfig cfg, TestResult r)
        {
            return Ask(owner, "Warning: this server's certificate has changed",
                cfg.Host + " is not presenting the certificate you trusted before. Someone may be intercepting your connection, " +
                "or the certificate may have been renewed.\n\nDo not continue unless you know why it changed. New fingerprint:",
                "Trust the new certificate", "Cancel", r.CertificateFingerprint, true);
        }

        /// <summary>True if the answer is a certificate question the user can accept.</summary>
        public static bool IsCertificateProblem(ServerConfig cfg, TestResult r)
        {
            return cfg.Protocol != Protocol.Sftp && (r.CertificateChanged || (!r.Ok && r.CertificateUntrusted));
        }

        /// <summary>Ask about an untrusted or changed certificate; pin it on explicit consent.</summary>
        public static bool AcceptCertificate(Window owner, ServerConfig cfg, TestResult r)
        {
            // Nothing to pin, or the pinned one is still refused: there is no question left to ask.
            if (string.IsNullOrEmpty(r.CertificatePem) || r.CertificatePem == cfg.PinnedCertificate) return false;
            bool changed = r.CertificateChanged || cfg.PinnedCertificate.Length > 0;
            if (!(changed ? TrustChangedCertificate(owner, cfg, r) : TrustNewCertificate(owner, cfg, r))) return false;
            cfg.AllowUntrustedCertificate = true;
            cfg.PinnedCertificate = r.CertificatePem;
            return true;
        }
    }

    /// <summary>Add or edit one server.</summary>
    sealed class ServerDialog
    {
        public readonly Window Window;
        /// <summary>Set when the user saved; null if cancelled.</summary>
        public ServerConfig Result { get; private set; }
        /// <summary>True when the server answered the test (not "Save anyway").</summary>
        public bool Verified { get; private set; }

        readonly ServerConfig original;
        readonly IDriveManager manager;
        readonly ComboBox type, letter;
        readonly TextBox host, port, user, keyFile, name, path, down, up;
        readonly PasswordBox password, passphrase;
        readonly RadioButton usePassword, useKey;
        readonly CheckBox start, readOnly, cert;
        readonly FrameworkElement authPanel, passwordPanel, keyPanel, certPanel, progress, form;
        readonly TextBlock status;
        readonly Button save, cancel, saveAnyway;
        readonly Expander more;

        bool portEdited, settingPort, closed;
        TaskCompletionSource<bool> cancelTest;
        // The trusted identity, valid only for the address it was obtained from.
        string pinKeys = "", pinCertificate = "", pinBanner, pinAddress = "";
        readonly FrameworkElement passwordSaved, passphraseSaved;

        public ServerDialog(Window owner, ServerConfig existing, IDriveManager manager, IEnumerable<ServerConfig> others)
        {
            original = existing;
            this.manager = manager;
            Window = Xaml.LoadWindow("ServerDialog.xaml");
            Xaml.SetOwner(Window, owner);
            var r = (FrameworkElement)Window.Content;
            type = r.Find<ComboBox>("TypeBox"); letter = r.Find<ComboBox>("LetterBox");
            host = r.Find<TextBox>("HostBox"); port = r.Find<TextBox>("PortBox"); user = r.Find<TextBox>("UserBox");
            keyFile = r.Find<TextBox>("KeyFileBox"); name = r.Find<TextBox>("NameBox"); path = r.Find<TextBox>("PathBox");
            down = r.Find<TextBox>("DownBox"); up = r.Find<TextBox>("UpBox");
            password = r.Find<PasswordBox>("PasswordBox"); passphrase = r.Find<PasswordBox>("PassphraseBox");
            usePassword = r.Find<RadioButton>("PasswordRadio"); useKey = r.Find<RadioButton>("KeyRadio");
            start = r.Find<CheckBox>("StartCheck"); readOnly = r.Find<CheckBox>("ReadOnlyCheck"); cert = r.Find<CheckBox>("CertCheck");
            authPanel = r.Find<FrameworkElement>("AuthPanel"); passwordPanel = r.Find<FrameworkElement>("PasswordPanel");
            keyPanel = r.Find<FrameworkElement>("KeyPanel"); certPanel = r.Find<FrameworkElement>("CertPanel");
            progress = r.Find<FrameworkElement>("Progress"); form = r.Find<FrameworkElement>("Form");
            status = r.Find<TextBlock>("StatusText");
            save = r.Find<Button>("SaveButton"); cancel = r.Find<Button>("CancelButton"); saveAnyway = r.Find<Button>("SaveAnywayButton");
            more = r.Find<Expander>("More");
            passwordSaved = r.Find<FrameworkElement>("PasswordSaved"); passphraseSaved = r.Find<FrameworkElement>("PassphraseSaved");

            Window.Title = existing == null ? "Add server" : "Edit server";
            r.Find<TextBlock>("TitleText").Text = Window.Title;
            var c = existing ?? new ServerConfig();
            type.SelectedIndex = (int)c.Protocol;
            host.Text = c.Host;
            port.Text = c.Port.ToString();
            portEdited = c.Port != ServerConfig.DefaultPort(c.Protocol);
            user.Text = c.User;
            keyFile.Text = c.KeyFile;   // saved secrets are never put back into the form
            (c.Auth == AuthKind.KeyFile ? useKey : usePassword).IsChecked = true;
            name.Text = c.Name == c.Host ? "" : c.Name;
            path.Text = c.RemotePath;
            start.IsChecked = c.ConnectAtStart;
            readOnly.IsChecked = c.ReadOnly;
            cert.IsChecked = c.AllowUntrustedCertificate;
            down.Text = Fmt.LimitText(c.DownloadLimit);
            up.Text = Fmt.LimitText(c.UploadLimit);
            pinKeys = c.PinnedHostKeys;
            pinCertificate = c.PinnedCertificate;
            pinBanner = c.ServerBanner;
            pinAddress = AddressKey(c);
            FillLetters(c, others);
            UpdateVisibility();
            UpdateNameHint();
            UpdateSavedHints();
            password.PasswordChanged += delegate { UpdateSavedHints(); };
            passphrase.PasswordChanged += delegate { UpdateSavedHints(); };
            keyFile.TextChanged += delegate { UpdateSavedHints(); };
            host.TextChanged += delegate { UpdateSavedHints(); };
            port.TextChanged += delegate { UpdateSavedHints(); };
            type.SelectionChanged += delegate { UpdateSavedHints(); };

            type.SelectionChanged += delegate
            {
                if (!portEdited) SetPort(ServerConfig.DefaultPort(Kind));
                UpdateVisibility();
            };
            port.TextChanged += delegate { if (!settingPort) portEdited = port.Text.Trim().Length > 0; };
            host.TextChanged += delegate { UpdateNameHint(); };
            host.LostKeyboardFocus += delegate { ApplyAddress(); };
            DataObject.AddPastingHandler(host, delegate
            {
                host.Dispatcher.BeginInvoke(new Action(ApplyAddress), DispatcherPriority.Background);
            });
            RoutedEventHandler auth = delegate { UpdateVisibility(); };
            usePassword.Checked += auth;
            useKey.Checked += auth;
            r.Find<Button>("BrowseButton").Click += delegate { Browse(); };
            save.Click += async delegate { await Save(); };
            saveAnyway.Click += delegate
            {
                var cfg = Collect();
                if (cfg != null) Finish(cfg, false);
            };
            cancel.Click += delegate { Cancel(); };
            Window.KeyDown += delegate(object s, KeyEventArgs e) { if (e.Key == Key.Escape) Cancel(); };
            Window.Closed += delegate { closed = true; if (cancelTest != null) cancelTest.TrySetResult(true); };
            Window.Loaded += delegate { if (existing == null) host.Focus(); };
        }

        Protocol Kind { get { return (Protocol)Math.Max(0, type.SelectedIndex); } }

        static string AddressKey(ServerConfig c)
        { return (int)c.Protocol + "|" + c.Host.ToLowerInvariant() + "|" + c.Port; }

        void SetPort(int p)
        {
            settingPort = true;
            port.Text = p.ToString();
            settingPort = false;
        }

        void FillLetters(ServerConfig c, IEnumerable<ServerConfig> others)
        {
            var taken = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var o in others) if (o.Id != c.Id && o.DriveLetter.Length > 0) taken.Add(o.DriveLetter);
            var letters = new List<string>();
            if (manager != null)
                foreach (var l in manager.FreeDriveLetters()) if (!taken.Contains(l)) letters.Add(l);
            if (c.DriveLetter.Length > 0 && !letters.Contains(c.DriveLetter)) letters.Insert(0, c.DriveLetter);
            letter.Items.Add("Automatic");
            foreach (var l in letters) letter.Items.Add(l);
            letter.SelectedItem = c.DriveLetter.Length > 0 ? c.DriveLetter : "Automatic";
        }

        void UpdateVisibility()
        {
            bool sftp = Kind == Protocol.Sftp;
            bool key = sftp && useKey.IsChecked == true;
            authPanel.Visibility = sftp ? Visibility.Visible : Visibility.Collapsed;
            passwordPanel.Visibility = key ? Visibility.Collapsed : Visibility.Visible;
            keyPanel.Visibility = key ? Visibility.Visible : Visibility.Collapsed;
            certPanel.Visibility = sftp ? Visibility.Collapsed : Visibility.Visible;
        }

        /// <summary>A saved password is only ever sent to the address it was saved for. Otherwise anyone at an
        /// unlocked PC could point the entry at their own server and collect it.</summary>
        bool HasSavedPassword
        {
            get
            {
                return original != null && original.Auth == AuthKind.Password && original.Password.Length > 0
                    && Kind == original.Protocol && port.Text.Trim() == original.Port.ToString()
                    && string.Equals(host.Text.Trim(), original.Host, StringComparison.OrdinalIgnoreCase);
            }
        }

        bool HasSavedPassphrase
        {
            get
            {
                return original != null && original.Auth == AuthKind.KeyFile && original.KeyPassphrase.Length > 0
                    && string.Equals(keyFile.Text.Trim().Trim('"'), original.KeyFile, StringComparison.OrdinalIgnoreCase);
            }
        }

        void UpdateSavedHints()
        {
            Hint(passwordSaved, password, HasSavedPassword, "Password");
            Hint(passphraseSaved, passphrase, HasSavedPassphrase, "Passphrase");
        }

        static void Hint(FrameworkElement hint, PasswordBox box, bool saved, string name)
        {
            hint.Visibility = saved && box.SecurePassword.Length == 0 ? Visibility.Visible : Visibility.Collapsed;
            AutomationProperties.SetName(box, saved ? name + ". Saved. Type to replace." : name);
        }

        void UpdateNameHint()
        {
            var h = Address.Parse(host.Text).Host;
            name.Tag = h.Length > 0 ? h : "Same as address";
        }

        /// <summary>Spread a pasted sftp://user@host:port/path over the fields.</summary>
        public void ApplyAddress()
        {
            string text = host.Text.Trim();
            var a = Address.Parse(text);
            if (a.Host == text || (a.Host.Length == 0 && a.Password == null)) return;
            if (a.Protocol != null) type.SelectedIndex = (int)a.Protocol.Value;
            if (a.Port != null) { SetPort(a.Port.Value); portEdited = a.Port.Value != ServerConfig.DefaultPort(Kind); }
            if (a.User != null) user.Text = a.User;
            if (a.Password != null) password.Password = a.Password;
            if (a.Path != null) path.Text = a.Path;
            host.IsUndoEnabled = false;   // drops the undo history, which would still hold a pasted password
            host.Text = a.Host;
            host.IsUndoEnabled = true;
        }

        void Browse()
        {
            var d = new Microsoft.Win32.OpenFileDialog { Title = "Choose your private key file", Filter = "All files|*.*" };
            string ssh = System.IO.Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), ".ssh");
            if (Directory.Exists(ssh)) d.InitialDirectory = ssh;
            if (d.ShowDialog(Window) == true) keyFile.Text = d.FileName;
        }

        /// <summary>The form as a config, or null after showing what is missing.</summary>
        ServerConfig Collect()
        {
            ApplyAddress();
            var c = original == null ? new ServerConfig() : original.Clone();
            c.Protocol = Kind;
            c.Host = host.Text.Trim();
            if (c.Host.Length == 0) return Invalid(host, "Enter the server's address.");
            if (c.Host.IndexOf(' ') >= 0) return Invalid(host, "The address cannot contain spaces.");
            int p;
            if (!int.TryParse(port.Text.Trim(), out p) || p < 1 || p > 65535) return Invalid(port, "The port is a number from 1 to 65535.");
            c.Port = p;
            c.User = user.Text.Trim();
            if (c.User.Length == 0) return Invalid(user, "Enter your username.");
            c.Auth = c.Protocol == Protocol.Sftp && useKey.IsChecked == true ? AuthKind.KeyFile : AuthKind.Password;
            c.Password = c.Auth != AuthKind.Password ? "" : password.Password.Length > 0 || !HasSavedPassword ? password.Password : original.Password;
            if (c.Auth == AuthKind.Password && password.Password.Length == 0 && !HasSavedPassword
                && original != null && original.Auth == AuthKind.Password && original.Password.Length > 0)
                return Invalid(password, "The address changed, so type the password again.");
            c.KeyFile = c.Auth == AuthKind.KeyFile ? keyFile.Text.Trim().Trim('"') : "";
            c.KeyPassphrase = c.Auth != AuthKind.KeyFile ? "" : passphrase.Password.Length > 0 || !HasSavedPassphrase ? passphrase.Password : original.KeyPassphrase;
            if (c.Auth == AuthKind.KeyFile && !File.Exists(c.KeyFile)) return Invalid(keyFile, "Choose your private key file. That file was not found.");
            c.Name = name.Text.Trim().Length > 0 ? name.Text.Trim() : c.Host;
            string l = letter.SelectedItem as string;
            c.DriveLetter = l == null || l == "Automatic" ? "" : l;
            c.RemotePath = path.Text.Trim();
            c.ConnectAtStart = start.IsChecked == true;
            c.ReadOnly = readOnly.IsChecked == true;
            long d, u;
            if (!Fmt.TryParseLimit(down.Text, out d)) { more.IsExpanded = true; return Invalid(down, Fmt.LimitError); }
            if (!Fmt.TryParseLimit(up.Text, out u)) { more.IsExpanded = true; return Invalid(up, Fmt.LimitError); }
            c.DownloadLimit = d;
            c.UploadLimit = u;
            bool samePin = c.Protocol == Protocol.Sftp && AddressKey(c) == pinAddress;
            c.PinnedHostKeys = samePin ? pinKeys : "";
            c.ServerBanner = samePin ? pinBanner : null;
            c.PinnedCertificate = c.Protocol != Protocol.Sftp && cert.IsChecked == true && AddressKey(c) == pinAddress ? pinCertificate : "";
            c.AllowUntrustedCertificate = c.PinnedCertificate.Length > 0;
            return c;
        }

        ServerConfig Invalid(Control field, string message)
        {
            Show(message, true);
            field.Focus();
            return null;
        }

        void Show(string message, bool error)
        {
            status.Visibility = Visibility.Visible;
            status.Say(message);
            status.SetResourceReference(TextBlock.ForegroundProperty, error ? "ErrorBrush" : "TextBrush");
        }

        void Pin(ServerConfig c, TestResult r)
        {
            c.PinnedHostKeys = pinKeys = r.HostKeys;
            c.ServerBanner = pinBanner = r.ServerBanner;
            pinAddress = AddressKey(c);
        }

        void SetTesting(bool testing)
        {
            form.IsEnabled = !testing;
            save.IsEnabled = !testing;
            progress.Visibility = testing && Theme.Animate ? Visibility.Visible : Visibility.Collapsed;
            if (testing)
            {
                saveAnyway.Visibility = Visibility.Collapsed;
                Show("Checking the server…", false);
            }
        }

        /// <summary>True when nothing that affects reaching an already trusted server changed.</summary>
        bool SameConnection(ServerConfig c)
        {
            var o = original;
            return o != null && AddressKey(o) == AddressKey(c) && o.User == c.User && o.Auth == c.Auth
                && o.Password == c.Password && o.KeyFile == c.KeyFile && o.KeyPassphrase == c.KeyPassphrase
                && o.RemotePath == c.RemotePath && o.AllowUntrustedCertificate == c.AllowUntrustedCertificate
                && o.PinnedCertificate == c.PinnedCertificate
                && (c.Protocol != Protocol.Sftp || c.PinnedHostKeys.Length > 0);
        }

        async Task Save()
        {
            var c = Collect();
            if (c == null) return;
            if (manager == null || SameConnection(c)) { Finish(c, false); return; }
            while (!closed)
            {
                SetTesting(true);
                // The password is only sent once the user has trusted the key.
                bool identify = c.Protocol == Protocol.Sftp && c.PinnedHostKeys.Length == 0;
                cancelTest = new TaskCompletionSource<bool>();
                TestResult r;
                try
                {
                    Task<TestResult> test = identify ? MessageDialog.Identify(manager, c) : manager.TestAsync(c.Clone());
                    if (await Task.WhenAny(test, cancelTest.Task) != test)
                    {
                        var ignored = test.ContinueWith(t => Log.Write("test-cancelled", t.Exception), TaskContinuationOptions.OnlyOnFaulted);
                        if (!closed) { SetTesting(false); Show("Check cancelled.", false); }
                        return;
                    }
                    r = await test;
                }
                catch (Exception ex)
                {
                    Log.Write("test", ex);
                    r = new TestResult { Message = "The server could not be checked." };
                }
                finally { cancelTest = null; }
                if (closed) return;
                SetTesting(false);
                status.Visibility = Visibility.Collapsed;

                if (r.HostKeyChanged)
                {
                    if (!MessageDialog.TrustChangedServer(Window, c, r))
                    {
                        Show("Not saved: the server's identity has changed and you did not trust the new key.", true);
                        return;
                    }
                    Pin(c, r);
                    continue;
                }
                if (MessageDialog.IsCertificateProblem(c, r))
                {
                    // A certificate warning is never offered "Save anyway".
                    if (!MessageDialog.AcceptCertificate(Window, c, r))
                    {
                        Show("Not saved: the server's certificate was not trusted.", true);
                        return;
                    }
                    pinCertificate = c.PinnedCertificate;
                    pinAddress = AddressKey(c);
                    cert.IsChecked = true;
                    continue;
                }
                if (identify && !string.IsNullOrEmpty(r.HostKeys))
                {
                    if (!MessageDialog.TrustNewServer(Window, c, r))
                    {
                        Show("Not saved: the server was not trusted.", true);
                        return;
                    }
                    Pin(c, r);
                    continue;
                }
                if (identify || !r.Ok)
                {
                    ShowFailure(string.IsNullOrEmpty(r.Message) ? "Could not connect to the server." : r.Message);
                    return;
                }
                if (r.ServerBanner != null) c.ServerBanner = r.ServerBanner;
                Finish(c, true);
                return;
            }
        }

        void Finish(ServerConfig c, bool verified)
        {
            Result = c;
            Verified = verified;
            Window.Close();
        }

        void Cancel()
        {
            if (cancelTest != null) cancelTest.TrySetResult(true);
            else Window.Close();
        }

        public void ShowFailure(string message)
        {
            Show(message, true);
            saveAnyway.Visibility = Visibility.Visible;
        }
    }

    sealed class LimitsDialog
    {
        public readonly Window Window;
        public bool Applied { get; private set; }
        public long Download { get; private set; }
        public long Upload { get; private set; }

        public LimitsDialog(Window owner, ServerConfig cfg)
        {
            Window = Xaml.LoadWindow("LimitsDialog.xaml");
            Xaml.SetOwner(Window, owner);
            var r = (FrameworkElement)Window.Content;
            r.Find<TextBlock>("NameText").Text = Fmt.DisplayName(cfg);
            var down = r.Find<TextBox>("DownBox");
            var up = r.Find<TextBox>("UpBox");
            var error = r.Find<TextBlock>("ErrorText");
            down.Text = Fmt.LimitText(cfg.DownloadLimit);
            up.Text = Fmt.LimitText(cfg.UploadLimit);
            r.Find<Button>("DownNone").Click += delegate { down.Text = ""; };
            r.Find<Button>("UpNone").Click += delegate { up.Text = ""; };
            r.Find<Button>("CancelButton").Click += delegate { Window.Close(); };
            r.Find<Button>("ApplyButton").Click += delegate
            {
                long d, u;
                if (!Fmt.TryParseLimit(down.Text, out d) || !Fmt.TryParseLimit(up.Text, out u))
                {
                    error.Text = Fmt.LimitError;
                    error.Visibility = Visibility.Visible;
                    return;
                }
                Download = d;
                Upload = u;
                Applied = true;
                Window.Close();
            };
            Window.Loaded += delegate { down.Focus(); down.SelectAll(); };
        }
    }

    sealed class SettingsDialog
    {
        public readonly Window Window;
        public bool Saved { get; private set; }

        /// <summary>checkNow returns the line to show under the button; null hides the update settings.</summary>
        public SettingsDialog(Window owner, AppSettings s, Func<Task<string>> checkNow)
        {
            Window = Xaml.LoadWindow("SettingsDialog.xaml");
            Xaml.SetOwner(Window, owner);
            var r = (FrameworkElement)Window.Content;
            var start = r.Find<CheckBox>("StartCheck");
            var tray = r.Find<CheckBox>("TrayCheck");
            var refresh = r.Find<TextBox>("RefreshBox");
            var error = r.Find<TextBlock>("ErrorText");
            var automatic = r.Find<CheckBox>("UpdateCheck");
            var check = r.Find<Button>("CheckNowButton");
            var answer = r.Find<TextBlock>("UpdateStatus");
            automatic.IsChecked = s.AutoCheckUpdates;
            if (checkNow == null) r.Find<FrameworkElement>("UpdatesPanel").Visibility = Visibility.Collapsed;
            check.Click += async delegate
            {
                check.IsEnabled = false;
                answer.Visibility = Visibility.Visible;
                answer.Say("Checking…");
                answer.Say(await checkNow());
                check.IsEnabled = true;
            };
            start.IsChecked = s.StartWithWindows;
            tray.IsChecked = s.CloseToTray;
            refresh.Text = s.LiveRefreshSeconds.ToString();
            r.Find<TextBlock>("VersionText").Text = "Citadel " + BuildInfo.Version;
            Link(r.Find<Button>("RcloneLink"));
            Link(r.Find<Button>("WinFspLink"));
            r.Find<Button>("LicencesButton").Click += delegate { LicencesWindow(Window).ShowDialog(); };
            r.Find<Button>("CancelButton").Click += delegate { Window.Close(); };
            r.Find<Button>("SaveButton").Click += delegate
            {
                int sec;
                if (!int.TryParse(refresh.Text.Trim(), out sec) || sec < 1 || sec > 3600)
                { error.Text = "The check interval is a whole number from 1 to 3600 seconds."; error.Visibility = Visibility.Visible; return; }
                s.StartWithWindows = start.IsChecked == true;
                s.CloseToTray = tray.IsChecked == true;
                s.LiveRefreshSeconds = sec;
                s.AutoCheckUpdates = automatic.IsChecked == true;
                Saved = true;
                Window.Close();
            };
        }

        public static Window LicencesWindow(Window owner)
        {
            string text = "";
            foreach (string name in new[] { "LICENSE", "THIRD-PARTY.md" })
                using (Stream s = Xaml.Resource(name))
                    if (s != null) text += new StreamReader(s).ReadToEnd() + "\n\n";
            return MessageDialog.Create(owner, "Licences", "Citadel and the software it includes.", null, "Close",
                text.Trim(), false, null);
        }

        /// <summary>The button's text is the address it opens.</summary>
        public static void Link(Button b)
        {
            string url = (string)b.Content;
            AutomationProperties.SetName(b, url);
            b.Click += delegate
            {
                try { Process.Start(url); }
                catch (System.ComponentModel.Win32Exception ex) { Log.Write("open-link", ex); }
            };
        }
    }
}
