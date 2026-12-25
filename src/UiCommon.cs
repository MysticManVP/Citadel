using System;
using System.Globalization;
using System.IO;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Automation;
using System.Windows.Automation.Peers;
using System.Windows.Controls;
using System.Windows.Markup;
using System.Text;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using Microsoft.Win32;

namespace Citadel
{
    static class Xaml
    {
        public static Stream Resource(string name)
        { return Assembly.GetExecutingAssembly().GetManifestResourceStream(name); }

        public static object Load(string resource)
        {
            using (Stream s = Resource(resource))
            {
                if (s == null) throw new InvalidOperationException("Missing resource " + resource);
                return XamlReader.Load(s);
            }
        }

        public static Window LoadWindow(string resource)
        {
            var w = (Window)Load(resource);
            w.SetResourceReference(Control.ForegroundProperty, "TextBrush");
            w.SetResourceReference(Control.FontFamilyProperty, "UiFont");
            Glass.Attach(w);
            using (Stream icon = Resource("app.ico"))
                if (icon != null) w.Icon = BitmapFrame.Create(icon, BitmapCreateOptions.None, BitmapCacheOption.OnLoad);
            return w;
        }

        public static T Find<T>(this FrameworkElement root, string name) where T : class
        {
            var found = root.FindName(name) as T;
            if (found == null) throw new InvalidOperationException("Missing element " + name);
            return found;
        }

        /// <summary>Sets text that screen readers should read out when it changes. WPF does not do that by
        /// itself for LiveSetting; the event has to be raised.</summary>
        public static void Say(this TextBlock t, string text)
        {
            text = text ?? "";
            if (t.Text == text) return;
            t.Text = text;
            if (text.Length == 0 || !AutomationPeer.ListenerExists(AutomationEvents.LiveRegionChanged)) return;
            AutomationProperties.SetLiveSetting(t, AutomationLiveSetting.Polite);
            var peer = UIElementAutomationPeer.CreatePeerForElement(t);
            if (peer != null) peer.RaiseAutomationEvent(AutomationEvents.LiveRegionChanged);
        }

        public static void SetOwner(Window child, Window owner)
        {
            if (owner != null && owner.IsVisible)
            {
                child.Owner = owner;
                child.WindowStartupLocation = WindowStartupLocation.CenterOwner;
            }
            else
            {
                child.WindowStartupLocation = WindowStartupLocation.CenterScreen;
                child.ShowInTaskbar = true;
            }
            child.MaxHeight = SystemParameters.WorkArea.Height;
        }
    }

    /// <summary>Light/dark colours that follow the Windows app setting, and the styles that use them.</summary>
    static class Theme
    {
        static Application app;
        static ResourceDictionary styles;
        static bool animated;
        public static bool Dark { get; private set; }

        /// <summary>False when the user turned Windows animations off.</summary>
        public static bool Animate { get { return SystemParameters.ClientAreaAnimation; } }

        public static void Init(Application a)
        {
            app = a;
            styles = null;
            Apply(SystemPrefersDark());
            Action follow = delegate
            {
                a.Dispatcher.BeginInvoke(new Action(delegate { Apply(SystemPrefersDark()); }));
            };
            UserPreferenceChangedEventHandler preference = delegate { follow(); };
            SessionSwitchEventHandler session = delegate { follow(); };   // remote desktop starts or ends
            SystemEvents.UserPreferenceChanged += preference;
            SystemEvents.SessionSwitch += session;
            a.Exit += delegate
            {
                SystemEvents.UserPreferenceChanged -= preference;
                SystemEvents.SessionSwitch -= session;
            };
        }

        static void LoadStyles()
        {
            if (styles != null && animated == Animate) return;
            animated = Animate;
            string xaml;
            using (var reader = new StreamReader(Xaml.Resource("Theme.xaml"), Encoding.UTF8)) xaml = reader.ReadToEnd();
            if (!animated) xaml = xaml.Replace("Duration=\"0:0:0.18\"", "Duration=\"0:0:0\"");
            var loaded = (ResourceDictionary)XamlReader.Parse(xaml);
            if (styles != null) app.Resources.MergedDictionaries.Remove(styles);
            app.Resources.MergedDictionaries.Add(styles = loaded);
        }

        static bool SystemPrefersDark()
        {
            try
            {
                using (var k = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize"))
                {
                    object v = k == null ? null : k.GetValue("AppsUseLightTheme");
                    return v is int && (int)v == 0;
                }
            }
            catch (System.Security.SecurityException) { return false; }
        }

        public static void Apply(bool dark)
        {
            Dark = dark;
            if (SystemParameters.HighContrast)
            {
                foreach (var key in new[] { "BackBrush", "TintBrush", "CardBrush", "MenuBrush", "FieldBrush", "KnobBrush" })
                    Set(key, SystemColors.WindowColor);
                Set("ControlBrush", SystemColors.ControlColor);
                Set("HoverBrush", SystemColors.ControlColor);
                Set("TrackBrush", SystemColors.ControlColor);
                foreach (var key in new[] { "EdgeBrush", "BorderLineBrush", "ControlBorderBrush", "TextBrush", "SubtleBrush", "OkBrush", "WarnBrush", "ErrorBrush" })
                    Set(key, SystemColors.WindowTextColor);
                Set("ShadowBrush", Colors.Transparent);
                Set("AccentBrush", SystemColors.HighlightColor);
                Set("AccentTextBrush", SystemColors.HighlightTextColor);
            }
            else
            {
                bool glass = Glass.Available;
                Set("BackBrush", dark ? "#1C1C1E" : "#EFEFF4");
                Tint(dark ? "#B3161618" : "#B3F2F2F7");
                if (glass)
                {
                    Fill("CardBrush", dark ? "#A63A3A3D" : "#D9FFFFFF", dark ? "#A62C2C2E" : "#B8FFFFFF");
                    Fill("EdgeBrush", dark ? "#52FFFFFF" : "#FFFFFFFF", dark ? "#12FFFFFF" : "#1A000000");
                }
                else
                {
                    Fill("CardBrush", dark ? "#303033" : "#FFFFFF", dark ? "#2C2C2E" : "#FCFCFD");
                    Fill("EdgeBrush", dark ? "#48484C" : "#E6E6EB", dark ? "#343437" : "#D4D4DA");
                }
                Set("MenuBrush", dark ? "#2C2C2E" : "#FBFBFD");
                Set("ControlBrush", dark ? "#1FFFFFFF" : "#E6FFFFFF");
                Set("FieldBrush", dark ? "#80000000" : "#F2FFFFFF");
                Set("HoverBrush", dark ? "#24FFFFFF" : "#0F000000");
                Set("ShadowBrush", dark ? "#33000000" : "#14000000");
                Set("BorderLineBrush", dark ? "#1FFFFFFF" : "#1A000000");
                Fill("ControlBorderBrush", dark ? "#3DFFFFFF" : "#1F000000", dark ? "#17FFFFFF" : "#33000000");
                Set("TrackBrush", dark ? "#636368" : "#8A8A90");
                Set("KnobBrush", "#FFFFFF");
                Set("TextBrush", dark ? "#FFFFFF" : "#111114");
                Set("SubtleBrush", dark ? "#D8D8DE" : "#3A3A40");
                Set("AccentBrush", dark ? "#64B5FF" : "#0056B8");
                Set("AccentTextBrush", dark ? "#00121F" : "#FFFFFF");
                Set("OkBrush", dark ? "#5BD770" : "#137A2A");
                Set("WarnBrush", dark ? "#FFD60A" : "#8F5200");
                Set("ErrorBrush", dark ? "#FFB0AA" : "#A3140A");
            }
            LoadStyles();
            foreach (Window w in app.Windows) Glass.Apply(w);
        }

        /// <summary>A tint over the Windows backdrop for readability. It fades out towards the top edge so the
        /// system's own caption buttons, drawn underneath, stay crisp.</summary>
        static void Tint(string hex)
        {
            Color full = Parse(hex), clear = Color.FromArgb(0, full.R, full.G, full.B);
            var b = new LinearGradientBrush { MappingMode = BrushMappingMode.Absolute, StartPoint = new Point(0, 0), EndPoint = new Point(0, 56) };
            b.GradientStops.Add(new GradientStop(clear, 0));
            b.GradientStops.Add(new GradientStop(clear, 30.0 / 56));
            b.GradientStops.Add(new GradientStop(full, 1));
            Put("TintBrush", b);
        }

        static Color Parse(string hex) { return (Color)ColorConverter.ConvertFromString(hex); }
        static void Set(string key, string hex) { Set(key, Parse(hex)); }
        static void Set(string key, Color c) { Put(key, new SolidColorBrush(c)); }
        static void Fill(string key, string top, string bottom) { Put(key, new LinearGradientBrush(Parse(top), Parse(bottom), 90)); }

        static void Put(string key, Brush b)
        {
            b.Freeze();
            app.Resources[key] = b;
        }
    }

    /// <summary>Text the UI shows and accepts.</summary>
    static class Fmt
    {
        const double MB = 1000000;

        public static string Speed(double bytesPerSec)
        {
            if (bytesPerSec >= MB) return (bytesPerSec / MB).ToString("0.0") + " MB/s";
            if (bytesPerSec >= 1000) return (bytesPerSec / 1000).ToString("0") + " KB/s";
            return bytesPerSec > 0 ? "<1 KB/s" : "0 KB/s";
        }

        /// <summary>Editable form: "" for no limit.</summary>
        public static string LimitText(long bytesPerSec)
        { return bytesPerSec <= 0 ? "" : (bytesPerSec / MB).ToString("0.######"); }

        public static string LimitLabel(long bytesPerSec)
        { return bytesPerSec <= 0 ? "No limit" : (bytesPerSec / MB).ToString("0.###") + " MB/s"; }

        /// <summary>MB/s to bytes per second. Empty, "No limit" or 0 mean no limit.</summary>
        public static bool TryParseLimit(string text, out long bytesPerSec)
        {
            bytesPerSec = 0;
            string t = (text ?? "").Trim();
            if (t.EndsWith("MB/s", StringComparison.OrdinalIgnoreCase)) t = t.Substring(0, t.Length - 4).Trim();
            if (t.Length == 0 || t.Equals("No limit", StringComparison.OrdinalIgnoreCase)) return true;
            t = t.Replace(CultureInfo.CurrentCulture.NumberFormat.NumberDecimalSeparator, ".");
            double v;
            if (!double.TryParse(t, NumberStyles.AllowDecimalPoint, CultureInfo.InvariantCulture, out v)) return false;
            if (v == 0) return true;
            if (v < 0.001 || v > 1000000) return false;
            bytesPerSec = (long)Math.Round(v * MB);
            return true;
        }

        public const string LimitError = "Enter a speed in MB/s of at least 0.001, such as 2.5, or leave it empty for no limit.";

        public static string Files(int n) { return n == 1 ? "1 file" : n + " files"; }

        public static string Protocol(Protocol p)
        { return p == Citadel.Protocol.Sftp ? "SFTP" : p == Citadel.Protocol.FtpsExplicit ? "FTPS" : "FTPS implicit"; }

        public static string DisplayName(ServerConfig c)
        { return string.IsNullOrWhiteSpace(c.Name) ? c.Host : c.Name; }
    }

    /// <summary>What could be read out of a pasted address such as sftp://user@host:22/folder.</summary>
    sealed class Address
    {
        public Protocol? Protocol;
        public string User, Password, Host, Path;
        public int? Port;

        public static Address Parse(string text)
        {
            var a = new Address();
            string s = (text ?? "").Trim();
            int scheme = s.IndexOf("://", StringComparison.Ordinal);
            if (scheme >= 0)
            {
                string name = s.Substring(0, scheme).ToLowerInvariant();
                if (name == "sftp" || name == "ssh") a.Protocol = Citadel.Protocol.Sftp;
                else if (name == "ftps" || name == "ftpes" || name == "ftp") a.Protocol = Citadel.Protocol.FtpsExplicit;
                s = s.Substring(scheme + 3);
            }
            // The user part ends at '@'. It is looked for first, so that a password holding '/' is never
            // mistaken for a folder and shown in clear text.
            int at = -1, first = s.IndexOf('/');
            string head = first < 0 ? s : s.Substring(0, first);
            if (head.IndexOf('@') >= 0) at = head.LastIndexOf('@');
            else
            {
                int colon = head.IndexOf(':'), digits;
                if (colon >= 0 && !head.StartsWith("[") && !int.TryParse(head.Substring(colon + 1), out digits)) at = s.LastIndexOf('@');
            }
            if (at >= 0)
            {
                string info = s.Substring(0, at);
                s = s.Substring(at + 1);
                int colon = info.IndexOf(':');
                if (colon >= 0)
                {
                    a.Password = Uri.UnescapeDataString(info.Substring(colon + 1));
                    info = info.Substring(0, colon);
                }
                if (info.Length > 0) a.User = Uri.UnescapeDataString(info);
            }
            int slash = s.IndexOf('/');
            if (slash >= 0)
            {
                string path = Uri.UnescapeDataString(s.Substring(slash)).TrimEnd('/');
                if (path.Length > 0) a.Path = path;
                s = s.Substring(0, slash);
            }
            string portText = null;
            if (s.StartsWith("["))
            {
                int end = s.IndexOf(']');
                if (end > 0)
                {
                    if (end + 1 < s.Length && s[end + 1] == ':') portText = s.Substring(end + 2);
                    s = s.Substring(1, end - 1);
                }
            }
            else
            {
                int colon = s.IndexOf(':');
                if (colon >= 0 && colon == s.LastIndexOf(':'))   // more than one colon is a bare IPv6 address
                {
                    portText = s.Substring(colon + 1);
                    s = s.Substring(0, colon);
                }
            }
            int port;
            if (int.TryParse(portText, NumberStyles.None, CultureInfo.InvariantCulture, out port) && port > 0 && port < 65536)
                a.Port = port;
            if (a.Protocol == Citadel.Protocol.FtpsExplicit && a.Port == 990) a.Protocol = Citadel.Protocol.FtpsImplicit;
            a.Host = s.Trim();
            return a;
        }
    }
}
