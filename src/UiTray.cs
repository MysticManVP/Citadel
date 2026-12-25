using System;
using System.Drawing;
using System.IO;
using WF = System.Windows.Forms;

namespace Citadel
{
    /// <summary>The icon near the clock.</summary>
    sealed class TrayUi : IDisposable
    {
        readonly MainUi main;
        readonly WF.NotifyIcon icon;
        readonly WF.ContextMenuStrip menu;
        bool disposed;

        public WF.ContextMenuStrip Menu { get { return menu; } }

        public TrayUi(MainUi main)
        {
            this.main = main;
            menu = new WF.ContextMenuStrip();
            menu.Items.Add("Open Citadel");   // a strip with no items never raises Opening
            menu.Opening += delegate(object s, System.ComponentModel.CancelEventArgs e) { Fill(); e.Cancel = false; };
            icon = new WF.NotifyIcon { Text = "Citadel", Icon = AppIcon(), ContextMenuStrip = menu, Visible = true };
            icon.MouseClick += delegate(object s, WF.MouseEventArgs e) { if (e.Button == WF.MouseButtons.Left) main.ShowWindow(); };
            icon.BalloonTipClicked += delegate { main.ShowWindow(); };
        }

        static Icon AppIcon()
        {
            using (Stream s = Xaml.Resource("app.ico"))
                return s == null ? SystemIcons.Application : new Icon(s, WF.SystemInformation.SmallIconSize);
        }

        public void Fill()
        {
            menu.Items.Clear();
            var open = menu.Items.Add("Open Citadel", null, delegate { main.ShowWindow(); });
            open.Font = new Font(open.Font, FontStyle.Bold);
            var servers = main.TrayItems();
            if (servers.Count > 0) menu.Items.Add(new WF.ToolStripSeparator());
            foreach (var s in servers)
            {
                var item = s;
                string name = item.Name.Length > 40 ? item.Name.Substring(0, 39) + "…" : item.Name;
                var entry = menu.Items.Add((item.Connected ? "Disconnect " : "Connect ") + name.Replace("&", "&&"), null,
                    delegate { main.ToggleFromTray(item.Id); });
                entry.Enabled = item.Enabled;
            }
            menu.Items.Add(new WF.ToolStripSeparator());
            menu.Items.Add("Quit", null, delegate { main.Quit(); });
        }

        public void Notify(string title, string text)
        {
            if (!disposed) icon.ShowBalloonTip(5000, title, text, WF.ToolTipIcon.Info);
        }

        public void Dispose()
        {
            if (disposed) return;
            disposed = true;
            icon.Visible = false;
            icon.Dispose();
            menu.Dispose();
        }
    }
}
