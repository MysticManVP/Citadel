using System;
using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Interop;
using System.Windows.Media;
using System.Windows.Shell;
using Microsoft.Win32;

namespace Citadel
{
    /// <summary>The translucent window material: the real Windows acrylic backdrop behind the whole window,
    /// or a solid colour where that is not available or not wanted.</summary>
    static class Glass
    {
        [DllImport("dwmapi.dll")] static extern int DwmSetWindowAttribute(IntPtr hwnd, int attribute, ref int value, int size);
        [DllImport("ntdll.dll")] static extern int RtlGetVersion(ref OsVersion v);

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        struct OsVersion
        {
            public int Size, Major, Minor, Build, Platform;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 128)] public string ServicePack;
        }

        const int ImmersiveDarkMode = 20, CornerPreference = 33, BackdropType = 38;
        const int BackdropNone = 1, BackdropAcrylic = 3, RoundCorners = 2;

        /// <summary>Room for the caption buttons above the content, and the smaller margin without them.</summary>
        const double GlassTop = 32, SolidTop = 12;

        /// <summary>Set by tests to see a given look regardless of this PC's settings.</summary>
        public static bool? Force = null;

        static readonly bool SupportedWindows = Build() >= 22621;   // Windows 11 22H2: system backdrop

        static int Build()
        {
            var v = new OsVersion { Size = Marshal.SizeOf(typeof(OsVersion)) };
            return RtlGetVersion(ref v) == 0 ? v.Build : 0;
        }

        public static bool Available
        {
            get
            {
                if (!SupportedWindows || SystemParameters.HighContrast) return false;
                return Force ?? (!SystemParameters.IsRemoteSession && TransparencyEnabled());
            }
        }

        static bool TransparencyEnabled()
        {
            try
            {
                using (var k = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize"))
                {
                    object v = k == null ? null : k.GetValue("EnableTransparency");
                    return !(v is int) || (int)v != 0;
                }
            }
            catch (System.Security.SecurityException) { return false; }
        }

        static readonly DependencyProperty AttachedProperty =
            DependencyProperty.RegisterAttached("Attached", typeof(bool), typeof(Glass), new PropertyMetadata(false));

        public static void Attach(Window w)
        {
            w.SetValue(AttachedProperty, true);
            w.SetResourceReference(Control.BackgroundProperty, "BackBrush");
            w.SourceInitialized += delegate { Apply(w); };
            w.StateChanged += delegate { Inset(w, Available); };
        }

        /// <summary>Also called again when the theme or a Windows setting changes.</summary>
        public static void Apply(Window w)
        {
            if (!(bool)w.GetValue(AttachedProperty)) return;
            IntPtr hwnd = new WindowInteropHelper(w).Handle;
            if (hwnd == IntPtr.Zero) return;
            var source = HwndSource.FromHwnd(hwnd);
            bool on = Available;
            Set(hwnd, ImmersiveDarkMode, Theme.Dark ? 1 : 0);
            if (on)
            {
                if (WindowChrome.GetWindowChrome(w) == null)
                    WindowChrome.SetWindowChrome(w, new WindowChrome
                    {
                        GlassFrameThickness = new Thickness(-1),
                        CaptionHeight = GlassTop,
                        ResizeBorderThickness = SystemParameters.WindowResizeBorderThickness,
                        UseAeroCaptionButtons = true,   // standard positions, and snap layouts on maximise
                        CornerRadius = new CornerRadius(0),
                        NonClientFrameEdges = NonClientFrameEdges.None
                    });
                w.SetResourceReference(Control.BackgroundProperty, "TintBrush");
                source.CompositionTarget.BackgroundColor = Colors.Transparent;
                Set(hwnd, CornerPreference, RoundCorners);
                Set(hwnd, BackdropType, BackdropAcrylic);
            }
            else
            {
                Set(hwnd, BackdropType, BackdropNone);
                WindowChrome.SetWindowChrome(w, null);
                w.SetResourceReference(Control.BackgroundProperty, "BackBrush");
                var back = Application.Current.Resources["BackBrush"] as SolidColorBrush;
                source.CompositionTarget.BackgroundColor = back == null ? SystemColors.WindowColor : back.Color;
            }
            Inset(w, on);
        }

        static void Inset(Window w, bool on)
        {
            var content = w.Content as FrameworkElement;
            if (content == null) return;
            // A maximised window with custom chrome hangs over the screen edge by the resize border.
            double edge = on && w.WindowState == WindowState.Maximized ? SystemParameters.WindowResizeBorderThickness.Left + 4 : 0;
            content.Margin = new Thickness(edge, (on ? GlassTop : SolidTop) + edge, edge, edge);
        }

        static void Set(IntPtr hwnd, int attribute, int value)
        {
            try { DwmSetWindowAttribute(hwnd, attribute, ref value, 4); }
            catch (DllNotFoundException) { }
        }
    }
}
