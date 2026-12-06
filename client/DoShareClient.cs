// DoShare Client
// Copyright (C) 2026 struuunz
// Dieses Programm ist freie Software unter der GNU General Public License
// Version 3 (oder spaeter), OHNE JEDE GEWAEHRLEISTUNG. Siehe Datei LICENSE.
//
// DoShare Client - Windows-Gegenstueck zu DOSHARE.COM
// Verbinden/Trennen per NFS-Client (mount/umount), Zwei-Fenster-Ansicht,
// Kopieren per Drag & Drop mit eigener, schneller Kopierroutine, ZIP-Archive lesen.
//
// Bauen (ohne Visual Studio, Compiler ist in Windows enthalten):
//   C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe /target:winexe
//      /r:System.IO.Compression.dll /r:System.IO.Compression.FileSystem.dll
//      /out:DoShareClient.exe DoShareClient.cs
// Sprachstand: C# 5 (damit der in Windows enthaltene csc.exe reicht).

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.IO.Compression;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Threading;
using System.Windows.Forms;

[assembly: System.Reflection.AssemblyTitle("DoShare Client")]
[assembly: System.Reflection.AssemblyVersion("1.3.0.0")]

namespace DoShare
{
    static class Program
    {
        [STAThread]
        static void Main()
        {
            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);
            Application.Run(new MainForm());
        }
    }

    // ------------------------------------------------------------------
    // Freigabeliste direkt per MOUNT-Protokoll (EXPORT) abfragen
    // ------------------------------------------------------------------
    static class NfsExports
    {
        static uint xidCounter = (uint)Environment.TickCount;

        static void Put32(List<byte> b, uint v)
        {
            b.Add((byte)(v >> 24)); b.Add((byte)(v >> 16));
            b.Add((byte)(v >> 8)); b.Add((byte)v);
        }

        static uint Get32(byte[] d, ref int p)
        {
            if (p + 4 > d.Length) throw new InvalidDataException("Antwort zu kurz");
            uint v = ((uint)d[p] << 24) | ((uint)d[p + 1] << 16) | ((uint)d[p + 2] << 8) | d[p + 3];
            p += 4;
            return v;
        }

        static string GetString(byte[] d, ref int p)
        {
            int len = (int)Get32(d, ref p);
            if (len < 0 || p + len > d.Length) throw new InvalidDataException("Ungueltiger String");
            string s = Encoding.Default.GetString(d, p, len);
            p += (len + 3) & ~3;
            return s;
        }

        static byte[] Call(string ip, int port, uint prog, uint vers, uint proc, byte[] args, out int pos)
        {
            uint xid = ++xidCounter;
            List<byte> b = new List<byte>();
            Put32(b, xid); Put32(b, 0); Put32(b, 2);
            Put32(b, prog); Put32(b, vers); Put32(b, proc);
            Put32(b, 0); Put32(b, 0);   // AUTH_NULL
            Put32(b, 0); Put32(b, 0);   // Verifier
            if (args != null) b.AddRange(args);
            byte[] req = b.ToArray();

            using (UdpClient udp = new UdpClient())
            {
                udp.Client.ReceiveTimeout = 1500;
                IPEndPoint ep = new IPEndPoint(IPAddress.Parse(ip), port);
                for (int attempt = 0; attempt < 3; attempt++)
                {
                    udp.Send(req, req.Length, ep);
                    try
                    {
                        while (true)
                        {
                            IPEndPoint from = null;
                            byte[] d = udp.Receive(ref from);
                            int p = 0;
                            if (Get32(d, ref p) != xid) continue;
                            if (Get32(d, ref p) != 1) continue;          // REPLY
                            if (Get32(d, ref p) != 0) throw new InvalidDataException("RPC abgelehnt");
                            Get32(d, ref p);                              // verf flavor
                            uint vlen = Get32(d, ref p);
                            p += (int)((vlen + 3) & ~3u);
                            uint acc = Get32(d, ref p);
                            if (acc != 0) throw new InvalidDataException("RPC-Fehler " + acc);
                            pos = p;
                            return d;
                        }
                    }
                    catch (SocketException) { }
                }
            }
            throw new TimeoutException("Keine Antwort von " + ip);
        }

        public static List<string> Query(string ip)
        {
            int mountPort = 635;
            try
            {
                List<byte> a = new List<byte>();
                Put32(a, 100005); Put32(a, 3); Put32(a, 17); Put32(a, 0);
                int p;
                byte[] r = Call(ip, 111, 100000, 2, 3, a.ToArray(), out p);
                int port = (int)Get32(r, ref p);
                if (port > 0) mountPort = port;
            }
            catch (Exception) { }   // Portmapper nicht erreichbar -> Standardport

            int pos;
            byte[] d = Call(ip, mountPort, 100005, 3, 5, null, out pos);
            List<string> list = new List<string>();
            while (Get32(d, ref pos) == 1)
            {
                list.Add(GetString(d, ref pos));
                while (Get32(d, ref pos) == 1) GetString(d, ref pos);   // Gruppen
            }
            return list;
        }
    }

    // ------------------------------------------------------------------
    // Einstellungen (INI neben der EXE)
    // ------------------------------------------------------------------
    class Settings
    {
        public string Ip = "";
        public string Share = "";
        public string Drive = "Z:";
        public string LocalPath = "";
        public bool UnmountOnExit = true;
        public int Rsize = 8, Wsize = 8;   // KB
        public int Timeout = 10;           // Sekunden pro NFS-Anfrage

        static string FileName
        {
            get { return Path.Combine(Path.GetDirectoryName(Application.ExecutablePath), "DoShareClient.ini"); }
        }

        public static Settings Load()
        {
            Settings s = new Settings();
            try
            {
                if (!File.Exists(FileName)) return s;
                foreach (string line in File.ReadAllLines(FileName))
                {
                    int i = line.IndexOf('=');
                    if (i <= 0) continue;
                    string k = line.Substring(0, i).Trim().ToLowerInvariant();
                    string v = line.Substring(i + 1).Trim();
                    if (k == "ip") s.Ip = v;
                    else if (k == "share") s.Share = v;
                    else if (k == "drive") s.Drive = v;
                    else if (k == "local") s.LocalPath = v;
                    else if (k == "unmountonexit") s.UnmountOnExit = v == "1";
                    else if (k == "rsize") int.TryParse(v, out s.Rsize);
                    else if (k == "wsize") int.TryParse(v, out s.Wsize);
                    else if (k == "timeout") int.TryParse(v, out s.Timeout);
                }
            }
            catch (Exception) { }
            return s;
        }

        public void Save()
        {
            try
            {
                File.WriteAllLines(FileName, new string[] {
                    "ip=" + Ip, "share=" + Share, "drive=" + Drive,
                    "local=" + LocalPath, "unmountonexit=" + (UnmountOnExit ? "1" : "0"),
                    "rsize=" + Rsize, "wsize=" + Wsize, "timeout=" + Timeout });
            }
            catch (Exception) { }
        }
    }

    // ------------------------------------------------------------------
    // Ein Dateifenster (Pfadzeile + Liste)
    // ------------------------------------------------------------------
    delegate void FilesDroppedHandler(object sender, string[] files);

    class FilePane : Panel
    {
        public ListView Lv;
        public bool Editing;
        public TextBox PathBox;
        public Label Title;
        public Button UpButton;
        string current = "";
        public event FilesDroppedHandler FilesDropped;   // Quellpfade, Ziel = CurrentPath bzw. Ordner
        public string DropTarget = "";
        public string ZipPath;           // != null: Fenster zeigt den Inhalt eines ZIP-Archivs
        public string ZipDir = "";       // Unterordner im Archiv ("" oder "ordner/")
        public bool InZip { get { return ZipPath != null; } }
        public string DropZipPath, DropZipBase;
        public event EventHandler Activated;
        public delegate void MenuHandler(object sender, string cmd);
        public event MenuHandler MenuCommand;
        ItemSorter sorter;
        static readonly string[] headers = { "Name", "Gr\u00f6\u00dfe", "Ge\u00e4ndert" };

        void OnColumnClick(object sender, ColumnClickEventArgs e)
        {
            if (sorter.Column == e.Column) sorter.Descending = !sorter.Descending;
            else { sorter.Column = e.Column; sorter.Descending = e.Column != 0; }
            Lv.Sort();
            UpdateHeaders();
        }

        void UpdateHeaders()
        {
            for (int i = 0; i < Lv.Columns.Count; i++)
                Lv.Columns[i].Text = headers[i] + (i == sorter.Column ? (sorter.Descending ? " \u25BC" : " \u25B2") : "");
        }

        public string CurrentPath { get { return current; } }

        public FilePane(string title)
        {
            Title = new Label();
            Title.Text = title;
            Title.Dock = DockStyle.Top;
            Title.Height = 20;
            Title.Font = new Font(Font, FontStyle.Bold);
            Title.TextAlign = ContentAlignment.MiddleLeft;

            Panel bar = new Panel();
            bar.Dock = DockStyle.Top;
            bar.Height = 26;
            UpButton = new Button();
            UpButton.Text = "\u2191";
            UpButton.Width = 28;
            UpButton.Dock = DockStyle.Left;
            UpButton.Click += delegate { GoUp(); };
            PathBox = new TextBox();
            PathBox.Dock = DockStyle.Fill;
            PathBox.KeyDown += delegate(object s, KeyEventArgs e)
            {
                if (e.KeyCode == Keys.Enter) { Navigate(PathBox.Text); e.SuppressKeyPress = true; }
            };
            bar.Controls.Add(PathBox);
            bar.Controls.Add(UpButton);

            Lv = new ListView();
            Lv.Dock = DockStyle.Fill;
            Lv.View = View.Details;
            Lv.FullRowSelect = true;
            Lv.HideSelection = false;
            Lv.AllowDrop = true;
            Lv.LabelEdit = true;
            Lv.Columns.Add("Name", 230);
            Lv.Columns.Add("Gr\u00f6\u00dfe", 90, HorizontalAlignment.Right);
            Lv.Columns.Add("Ge\u00e4ndert", 120);
            sorter = new ItemSorter();
            Lv.ListViewItemSorter = sorter;
            Lv.ColumnClick += OnColumnClick;
            Lv.Enter += delegate { if (Activated != null) Activated(this, EventArgs.Empty); };
            Lv.MouseDown += delegate { if (Activated != null) Activated(this, EventArgs.Empty); };
            UpdateHeaders();
            Lv.DoubleClick += delegate { OpenSelected(); };
            Lv.KeyDown += OnKey;
            Lv.ItemDrag += OnItemDrag;
            Lv.DragEnter += OnDragOver;
            Lv.DragOver += OnDragOver;
            Lv.DragDrop += OnDragDrop;
            Lv.AfterLabelEdit += OnAfterLabelEdit;
            Lv.BeforeLabelEdit += delegate(object s, LabelEditEventArgs e)
            {
                if (Lv.Items[e.Item].Tag == null || InZip) e.CancelEdit = true;   // ".." / ZIP nicht umbenennen
                else Editing = true;
            };

            ContextMenuStrip menu = new ContextMenuStrip();
            menu.Items.Add("Neuer Ordner\tF7", null, delegate { if (MenuCommand != null) MenuCommand(this, "mkdir"); });
            menu.Items.Add("Umbenennen\tF2", null, delegate { if (MenuCommand != null) MenuCommand(this, "rename"); });
            menu.Items.Add("L\u00f6schen\tEntf", null, delegate { if (MenuCommand != null) MenuCommand(this, "delete"); });
            menu.Items.Add(new ToolStripSeparator());
            menu.Items.Add("Aktualisieren", null, delegate { Refresh2(); });
            Lv.ContextMenuStrip = menu;

            Controls.Add(Lv);
            Controls.Add(bar);
            Controls.Add(Title);
        }

        public void Clear()
        {
            current = "";
            PathBox.Text = "";
            Lv.Items.Clear();
        }

        public void Navigate(string path)
        {
            try
            {
                path = Path.GetFullPath(path);
                if (File.Exists(path) && path.EndsWith(".zip", StringComparison.OrdinalIgnoreCase))
                {
                    EnterZip(path, "");
                    return;
                }
                DirectoryInfo test = new DirectoryInfo(path);
                if (!test.Exists) throw new DirectoryNotFoundException(path);
                ZipPath = null;
                ZipDir = "";
                DirectoryInfo di = new DirectoryInfo(path);
                List<FileSystemInfo> entries = new List<FileSystemInfo>(di.GetFileSystemInfos());
                entries.Sort(delegate(FileSystemInfo a, FileSystemInfo b)
                {
                    bool da = a is DirectoryInfo, db = b is DirectoryInfo;
                    if (da != db) return da ? -1 : 1;
                    return string.Compare(a.Name, b.Name, StringComparison.CurrentCultureIgnoreCase);
                });
                Lv.BeginUpdate();
                Lv.Items.Clear();
                if (di.Parent != null)
                {
                    ListViewItem up = new ListViewItem("..");
                    up.SubItems.Add("").Tag = -2L;
                    up.SubItems.Add("").Tag = DateTime.MinValue;
                    Lv.Items.Add(up);
                }
                foreach (FileSystemInfo fi in entries)
                {
                    if ((fi.Attributes & FileAttributes.Hidden) != 0 && (fi.Attributes & FileAttributes.System) != 0) continue;
                    bool dir = fi is DirectoryInfo;
                    ListViewItem it = new ListViewItem(dir ? "[" + fi.Name + "]" : fi.Name);
                    it.SubItems.Add(dir ? "<Ordner>" : FormatSize(((FileInfo)fi).Length)).Tag = dir ? -1L : ((FileInfo)fi).Length;
                    it.SubItems.Add(dir ? "" : fi.LastWriteTime.ToString("dd.MM.yyyy HH:mm")).Tag = dir ? DateTime.MinValue : fi.LastWriteTime;
                    it.Tag = fi.FullName;
                    if (dir) it.ForeColor = Color.DarkBlue;
                    Lv.Items.Add(it);
                }
                Lv.Sort();
                Lv.EndUpdate();
                current = path;
                try { lastSig = Signature(path); } catch (Exception) { lastSig = ""; }
                PathBox.Text = path;
            }
            catch (Exception ex)
            {
                MessageBox.Show(this, "Ordner kann nicht ge\u00f6ffnet werden:\n" + ex.Message, "DoShare",
                    MessageBoxButtons.OK, MessageBoxIcon.Warning);
            }
        }

        public void Refresh2()
        {
            if (InZip) EnterZip(ZipPath, ZipDir);
            else if (current.Length > 0) Navigate(current);
        }

        static ListViewItem MakeItem(string text, bool dir, long size, DateTime time, string tag)
        {
            ListViewItem it = new ListViewItem(dir ? "[" + text + "]" : text);
            it.SubItems.Add(dir ? "<Ordner>" : FormatSize(size)).Tag = dir ? -1L : size;
            it.SubItems.Add(dir ? "" : time.ToString("dd.MM.yyyy HH:mm")).Tag = dir ? DateTime.MinValue : time;
            it.Tag = tag;
            if (dir) it.ForeColor = Color.DarkBlue;
            return it;
        }

        // Inhalt eines ZIP-Archivs anzeigen (nur lesend)
        public void EnterZip(string zip, string dir)
        {
            try
            {
                List<ListViewItem> items = new List<ListViewItem>();
                Dictionary<string, bool> dirs = new Dictionary<string, bool>(StringComparer.OrdinalIgnoreCase);
                using (ZipArchive za = ZipFile.OpenRead(zip))
                {
                    foreach (ZipArchiveEntry en in za.Entries)
                    {
                        string name = en.FullName.Replace('\\', '/');
                        if (!name.StartsWith(dir, StringComparison.OrdinalIgnoreCase)) continue;
                        string rest = name.Substring(dir.Length);
                        if (rest.Length == 0) continue;
                        int i = rest.IndexOf('/');
                        if (i >= 0)
                        {
                            string d = rest.Substring(0, i);
                            if (d.Length == 0 || dirs.ContainsKey(d)) continue;
                            dirs[d] = true;
                            items.Add(MakeItem(d, true, 0, DateTime.MinValue, "zip:" + dir + d + "/"));
                        }
                        else items.Add(MakeItem(rest, false, en.Length, en.LastWriteTime.DateTime, "zip:" + en.FullName));
                    }
                }
                Lv.BeginUpdate();
                Lv.Items.Clear();
                ListViewItem up = new ListViewItem("..");
                up.SubItems.Add("").Tag = -2L;
                up.SubItems.Add("").Tag = DateTime.MinValue;
                Lv.Items.Add(up);
                Lv.Items.AddRange(items.ToArray());
                Lv.Sort();
                Lv.EndUpdate();
                ZipPath = zip;
                ZipDir = dir;
                current = zip + (dir.Length > 0 ? "\\" + dir.TrimEnd('/').Replace('/', '\\') : "");
                PathBox.Text = current + "   [ZIP, nur lesen]";
                lastSig = "";
            }
            catch (Exception ex)
            {
                MessageBox.Show(this, "ZIP-Archiv kann nicht ge\u00f6ffnet werden:\n" + ex.Message, "DoShare",
                    MessageBoxButtons.OK, MessageBoxIcon.Warning);
            }
        }

        string lastSig = "";

        static string Signature(string path)
        {
            StringBuilder sb = new StringBuilder();
            foreach (FileSystemInfo fi in new DirectoryInfo(path).GetFileSystemInfos())
            {
                sb.Append(fi.Name).Append('|');
                FileInfo f = fi as FileInfo;
                if (f != null) sb.Append(f.Length).Append('|').Append(f.LastWriteTime.Ticks);
                sb.Append('\n');
            }
            return sb.ToString();
        }

        // Nur neu aufbauen, wenn sich der Ordnerinhalt geaendert hat; Auswahl bleibt erhalten
        public void SoftRefresh()
        {
            if (current.Length == 0 || Editing || InZip) return;
            string sig;
            try { sig = Signature(current); }
            catch (Exception) { return; }
            if (sig == lastSig) return;
            List<string> sel = new List<string>(SelectedPaths());
            string focused = Lv.FocusedItem != null ? Lv.FocusedItem.Tag as string : null;
            int top = Lv.TopItem != null ? Lv.TopItem.Index : 0;
            Navigate(current);
            foreach (ListViewItem it in Lv.Items)
            {
                string t = it.Tag as string;
                if (t == null) continue;
                if (sel.Contains(t)) it.Selected = true;
                if (t == focused) it.Focused = true;
            }
            if (top > 0 && top < Lv.Items.Count) { try { Lv.TopItem = Lv.Items[top]; } catch (Exception) { } }
        }

        public void GoUp()
        {
            if (current.Length == 0) return;
            if (InZip)
            {
                if (ZipDir.Length == 0) { Navigate(Path.GetDirectoryName(ZipPath)); return; }
                string d = ZipDir.TrimEnd('/');
                int i = d.LastIndexOf('/');
                EnterZip(ZipPath, i >= 0 ? d.Substring(0, i + 1) : "");
                return;
            }
            DirectoryInfo p = Directory.GetParent(current);
            if (p != null) Navigate(p.FullName);
        }

        public static string FormatSize(long n)
        {
            if (n < 1024) return n + " B";
            if (n < 1024 * 1024) return (n / 1024.0).ToString("0.0") + " KB";
            if (n < 1024L * 1024 * 1024) return (n / 1048576.0).ToString("0.0") + " MB";
            return (n / 1073741824.0).ToString("0.00") + " GB";
        }

        public string[] SelectedPaths()
        {
            List<string> l = new List<string>();
            foreach (ListViewItem it in Lv.SelectedItems)
                if (it.Tag != null) l.Add((string)it.Tag);
            return l.ToArray();
        }

        void OpenSelected()
        {
            if (Lv.SelectedItems.Count != 1) return;
            ListViewItem it = Lv.SelectedItems[0];
            if (it.Tag == null) { GoUp(); return; }
            string p = (string)it.Tag;
            if (InZip)
            {
                string en = p.Substring(4);
                if (en.EndsWith("/")) { EnterZip(ZipPath, en); return; }
                try   // Datei aus dem Archiv in einen Temp-Ordner entpacken und oeffnen
                {
                    string tmp = Path.Combine(Path.GetTempPath(), "DoShareZip");
                    Directory.CreateDirectory(tmp);
                    string f = Path.Combine(tmp, Path.GetFileName(en.Replace('/', '\\')));
                    using (ZipArchive za = ZipFile.OpenRead(ZipPath))
                    {
                        ZipArchiveEntry e = za.GetEntry(en);
                        if (e != null) e.ExtractToFile(f, true);
                    }
                    Process.Start(f);
                }
                catch (Exception ex) { MessageBox.Show(this, ex.Message, "DoShare"); }
                return;
            }
            if (Directory.Exists(p)) Navigate(p);
            else if (p.EndsWith(".zip", StringComparison.OrdinalIgnoreCase)) EnterZip(p, "");
            else
            {
                try { Process.Start(p); }
                catch (Exception ex) { MessageBox.Show(this, ex.Message, "DoShare"); }
            }
        }

        void OnKey(object sender, KeyEventArgs e)
        {
            if (e.KeyCode == Keys.Enter) { OpenSelected(); e.Handled = true; }
            else if (e.KeyCode == Keys.Back) { GoUp(); e.Handled = true; }
            else if (e.KeyCode == Keys.F2 && Lv.SelectedItems.Count == 1) Lv.SelectedItems[0].BeginEdit();
            else if (e.KeyCode == Keys.A && e.Control)
                foreach (ListViewItem it in Lv.Items) it.Selected = it.Tag != null;
        }

        void OnItemDrag(object sender, ItemDragEventArgs e)
        {
            string[] paths = SelectedPaths();
            if (paths.Length == 0) return;
            if (InZip)
            {
                DataObject z = new DataObject();
                z.SetData("DoShareZip", paths);
                z.SetData("DoShareZipInfo", ZipPath + "|" + ZipDir);
                Lv.DoDragDrop(z, DragDropEffects.Copy);
                return;
            }
            DataObject d = new DataObject(DataFormats.FileDrop, paths);
            d.SetData("DoShareSource", current);
            Lv.DoDragDrop(d, DragDropEffects.Copy);
        }

        string TargetFor(DragEventArgs e)
        {
            Point pt = Lv.PointToClient(new Point(e.X, e.Y));
            ListViewItem it = Lv.GetItemAt(pt.X, pt.Y);
            if (it != null && it.Tag != null && Directory.Exists((string)it.Tag)) return (string)it.Tag;
            return current;
        }

        void OnDragOver(object sender, DragEventArgs e)
        {
            e.Effect = DragDropEffects.None;
            if (current.Length == 0 || InZip) return;
            if (e.Data.GetDataPresent("DoShareZip")) { e.Effect = DragDropEffects.Copy; return; }
            if (!e.Data.GetDataPresent(DataFormats.FileDrop)) return;
            string target = TargetFor(e);
            string src = e.Data.GetData("DoShareSource") as string;
            if (src != null && string.Equals(src, target, StringComparison.OrdinalIgnoreCase)) return;
            e.Effect = DragDropEffects.Copy;
        }

        void OnDragDrop(object sender, DragEventArgs e)
        {
            DropZipPath = null;
            DropZipBase = "";
            string[] files;
            if (e.Data.GetDataPresent("DoShareZip"))
            {
                files = e.Data.GetData("DoShareZip") as string[];
                string info = e.Data.GetData("DoShareZipInfo") as string;
                if (info == null) return;
                int i = info.LastIndexOf('|');
                DropZipPath = info.Substring(0, i);
                DropZipBase = info.Substring(i + 1);
            }
            else files = e.Data.GetData(DataFormats.FileDrop) as string[];
            if (files == null || files.Length == 0) return;
            DropTarget = TargetFor(e);
            if (FilesDropped != null) FilesDropped(this, files);
        }

        void OnAfterLabelEdit(object sender, LabelEditEventArgs e)
        {
            Editing = false;
            if (e.Label == null) return;
            e.CancelEdit = true;
            string oldPath = (string)Lv.Items[e.Item].Tag;
            string newName = e.Label.Trim().TrimStart('[').TrimEnd(']');
            if (newName.Length == 0) return;
            string newPath = Path.Combine(Path.GetDirectoryName(oldPath), newName);
            try
            {
                if (Directory.Exists(oldPath)) Directory.Move(oldPath, newPath);
                else File.Move(oldPath, newPath);
            }
            catch (Exception ex)
            {
                MessageBox.Show(this, "Umbenennen fehlgeschlagen:\n" + ex.Message, "DoShare");
            }
            BeginInvoke(new MethodInvoker(Refresh2));
        }
    }

    // Sortierung: ".." oben, Ordner vor Dateien, dann nach gewaehlter Spalte
    class ItemSorter : System.Collections.IComparer
    {
        public int Column = 0;
        public bool Descending = false;

        public int Compare(object x, object y)
        {
            ListViewItem a = (ListViewItem)x, b = (ListViewItem)y;
            if (a.Tag == null) return -1;
            if (b.Tag == null) return 1;
            long sa = (long)a.SubItems[1].Tag, sb = (long)b.SubItems[1].Tag;
            bool da = sa < 0, db = sb < 0;
            if (da != db) return da ? -1 : 1;
            int r = 0;
            if (Column == 1 && !da) r = sa.CompareTo(sb);
            else if (Column == 2) r = ((DateTime)a.SubItems[2].Tag).CompareTo((DateTime)b.SubItems[2].Tag);
            if (r == 0) r = string.Compare(a.Text.Trim('[', ']'), b.Text.Trim('[', ']'), StringComparison.CurrentCultureIgnoreCase);
            return Descending ? -r : r;
        }
    }

    // ------------------------------------------------------------------
    // Kopierauftrag im Hintergrund
    // ------------------------------------------------------------------
    class CopyJob
    {
        public string[] Sources;
        public string Target;
        public string ZipPath, ZipBase = "";   // Quelle ist ein ZIP-Archiv
        public volatile bool Cancel;
        public long TotalBytes, DoneBytes;
        public int TotalFiles, DoneFiles;
        public string CurrentFile = "";
        public string Error;
        public Stopwatch Watch = new Stopwatch();

        class Item { public string Src, Dst, Entry; public long Size; public bool IsDir; public DateTime Time; }
        List<Item> items = new List<Item>();

        public Func<string, DialogResult> AskOverwrite;   // vom UI-Thread beantwortet
        bool overwriteAll, skipAll;

        void Collect(string src, string dstDir)
        {
            if (Directory.Exists(src))
            {
                DirectoryInfo di = new DirectoryInfo(src);
                string d = Path.Combine(dstDir, di.Name);
                Item dir = new Item();
                dir.Src = src; dir.Dst = d; dir.IsDir = true; dir.Time = di.LastWriteTime;
                items.Add(dir);
                foreach (FileSystemInfo fi in di.GetFileSystemInfos())
                {
                    if (Cancel) return;
                    Collect(fi.FullName, d);
                }
            }
            else if (File.Exists(src))
            {
                FileInfo fi = new FileInfo(src);
                Item it = new Item();
                it.Src = src; it.Dst = Path.Combine(dstDir, fi.Name); it.Size = fi.Length; it.Time = fi.LastWriteTime;
                items.Add(it);
                TotalBytes += fi.Length;
                TotalFiles++;
            }
        }

        // Eintraege aus dem Archiv sammeln; Pfade relativ zum angezeigten ZIP-Ordner
        void CollectZip(ZipArchive za)
        {
            foreach (string tag in Sources)
            {
                string sel = tag.Substring(4);
                foreach (ZipArchiveEntry en in za.Entries)
                {
                    string name = en.FullName.Replace('\\', '/');
                    bool match = sel.EndsWith("/") ? name.StartsWith(sel, StringComparison.OrdinalIgnoreCase)
                                                   : string.Equals(name, sel, StringComparison.OrdinalIgnoreCase);
                    if (!match || !name.StartsWith(ZipBase, StringComparison.OrdinalIgnoreCase)) continue;
                    string rel = name.Substring(ZipBase.Length);
                    if (rel.Length == 0 || ("/" + rel + "/").Contains("/../")) continue;   // Schutz vor "../"
                    Item it = new Item();
                    it.Dst = Path.Combine(Target, rel.TrimEnd('/').Replace('/', '\\'));
                    it.Src = name;
                    it.Time = en.LastWriteTime.DateTime;
                    if (name.EndsWith("/")) it.IsDir = true;
                    else
                    {
                        it.Entry = en.FullName;
                        it.Size = en.Length;
                        TotalBytes += en.Length;
                        TotalFiles++;
                    }
                    items.Add(it);
                }
            }
        }

        public void Run()
        {
            ZipArchive za = null;
            try
            {
                CurrentFile = "Dateien werden gez\u00e4hlt ...";
                if (ZipPath != null)
                {
                    za = ZipFile.OpenRead(ZipPath);
                    CollectZip(za);
                }
                else foreach (string s in Sources)
                {
                    string full = Path.GetFullPath(s).TrimEnd('\\');
                    string tgt = Path.GetFullPath(Target).TrimEnd('\\');
                    if (Directory.Exists(full) && (tgt + "\\").StartsWith(full + "\\", StringComparison.OrdinalIgnoreCase))
                        throw new IOException("Ein Ordner kann nicht in sich selbst kopiert werden.");
                    Collect(s, Target);
                }
                Watch.Start();
                byte[] buf = new byte[64 * 1024];
                foreach (Item it in items)
                {
                    if (Cancel) break;
                    if (it.IsDir) { Directory.CreateDirectory(it.Dst); continue; }
                    CurrentFile = it.Src;
                    if (File.Exists(it.Dst))
                    {
                        if (skipAll) { DoneBytes += it.Size; DoneFiles++; continue; }
                        if (!overwriteAll)
                        {
                            DialogResult r = AskOverwrite(it.Dst);
                            if (r == DialogResult.Cancel) { Cancel = true; break; }
                            if (r == DialogResult.Ignore) { skipAll = true; DoneBytes += it.Size; DoneFiles++; continue; }
                            if (r == DialogResult.No) { DoneBytes += it.Size; DoneFiles++; continue; }
                            if (r == DialogResult.Retry) overwriteAll = true;
                        }
                        File.SetAttributes(it.Dst, FileAttributes.Normal);
                    }
                    if (it.Entry != null) Directory.CreateDirectory(Path.GetDirectoryName(it.Dst));
                    using (Stream fin = it.Entry != null ? za.GetEntry(it.Entry).Open()
                        : new FileStream(it.Src, FileMode.Open, FileAccess.Read, FileShare.Read, buf.Length))
                    using (FileStream fout = new FileStream(it.Dst, FileMode.Create, FileAccess.Write, FileShare.None, buf.Length))
                    {
                        int n;
                        while ((n = fin.Read(buf, 0, buf.Length)) > 0)
                        {
                            if (Cancel) break;
                            fout.Write(buf, 0, n);
                            Interlocked.Add(ref DoneBytes, n);
                        }
                    }
                    if (Cancel) { try { File.Delete(it.Dst); } catch (Exception) { } break; }
                    try { File.SetLastWriteTime(it.Dst, it.Time); } catch (Exception) { }
                    DoneFiles++;
                }
            }
            catch (Exception ex)
            {
                Error = ex.Message + (CurrentFile.Length > 0 ? "\n(" + CurrentFile + ")" : "");
            }
            finally
            {
                if (za != null) za.Dispose();
            }
            Watch.Stop();
        }
    }

    // ------------------------------------------------------------------
    // Hauptfenster
    // ------------------------------------------------------------------
    class MainForm : Form
    {
        Settings settings;
        TextBox ipBox;
        ComboBox shareBox, driveBox, rBox, wBox, toBox;
        Button listButton, connectButton;
        CheckBox unmountCheck;
        Label statusLabel;
        FilePane localPane, remotePane;
        Panel progressPanel;
        ProgressBar progress;
        Label progressLabel;
        Button cancelButton;
        System.Windows.Forms.Timer progressTimer;
        CopyJob job;
        Thread jobThread;
        FilePane jobTargetPane;
        string mountedDrive = "";

        public MainForm()
        {
            settings = Settings.Load();
            Text = "DoShare Client 1.3";
            Size = new Size(1000, 640);
            MinimumSize = new Size(700, 400);
            StartPosition = FormStartPosition.CenterScreen;
            KeyPreview = true;

            // --- Verbindungsleiste
            FlowLayoutPanel top = new FlowLayoutPanel();
            top.Dock = DockStyle.Top;
            top.Height = 36;
            top.Padding = new Padding(4, 6, 4, 0);
            top.WrapContents = false;

            top.Controls.Add(MakeLabel("DOS-PC (IP):"));
            ipBox = new TextBox();
            ipBox.Width = 110;
            ipBox.Text = settings.Ip;
            top.Controls.Add(ipBox);

            listButton = new Button();
            listButton.Text = "Freigaben";
            listButton.AutoSize = true;
            listButton.Click += delegate { LoadShares(); };
            top.Controls.Add(listButton);

            top.Controls.Add(MakeLabel("Freigabe:"));
            shareBox = new ComboBox();
            shareBox.Width = 120;
            if (settings.Share.Length > 0) { shareBox.Items.Add(settings.Share); shareBox.SelectedIndex = 0; }
            top.Controls.Add(shareBox);

            top.Controls.Add(MakeLabel("Laufwerk:"));
            driveBox = new ComboBox();
            driveBox.DropDownStyle = ComboBoxStyle.DropDownList;
            driveBox.Width = 50;
            FillDrives();
            top.Controls.Add(driveBox);

            // --- zweite Zeile: Optionen
            FlowLayoutPanel opts = new FlowLayoutPanel();
            opts.Dock = DockStyle.Top;
            opts.Height = 30;
            opts.Padding = new Padding(4, 2, 4, 0);
            opts.WrapContents = false;
            ToolTip tip = new ToolTip();
            opts.Controls.Add(MakeLabel("Blockgr\u00f6\u00dfe (KB)  Lesen:"));
            rBox = MakeSizeBox(settings.Rsize);
            opts.Controls.Add(rBox);
            opts.Controls.Add(MakeLabel("Schreiben:"));
            wBox = MakeSizeBox(settings.Wsize);
            opts.Controls.Add(wBox);
            string t = "Blockgr\u00f6\u00dfe f\u00fcr NFS (rsize/wsize). DoShare kann bis 8 KB.\n" +
                "Ohne XMS-Treiber auf dem DOS-Rechner nur 1 KB beim Schreiben.\n" +
                "Wird beim n\u00e4chsten Verbinden \u00fcbernommen.";
            tip.SetToolTip(rBox, t);
            tip.SetToolTip(wBox, t);
            opts.Controls.Add(MakeLabel("Timeout (s):"));
            toBox = new ComboBox();
            toBox.DropDownStyle = ComboBoxStyle.DropDownList;
            toBox.Width = 48;
            toBox.Margin = new Padding(2, 2, 6, 0);
            toBox.Items.AddRange(new object[] { "2", "5", "10", "20", "30" });
            int ti = toBox.Items.IndexOf(settings.Timeout.ToString());
            toBox.SelectedIndex = ti >= 0 ? ti : 2;
            tip.SetToolTip(toBox, "So lange wartet Windows auf eine Antwort des DOS-Rechners (3 Versuche).\n" +
                "Bei Fehlern in tiefen oder grossen Ordnern erhoehen.");
            opts.Controls.Add(toBox);

            connectButton = new Button();
            connectButton.Text = "Verbinden";
            connectButton.AutoSize = true;
            connectButton.Click += delegate { if (mountedDrive.Length > 0) Disconnect(); else Connect(); };
            top.Controls.Add(connectButton);

            unmountCheck = new CheckBox();
            unmountCheck.Text = "Beim Beenden trennen";
            unmountCheck.AutoSize = true;
            unmountCheck.Checked = settings.UnmountOnExit;
            unmountCheck.Margin = new Padding(20, 5, 0, 0);
            opts.Controls.Add(unmountCheck);

            statusLabel = MakeLabel("");
            statusLabel.ForeColor = Color.DimGray;
            top.Controls.Add(statusLabel);

            // --- Werkzeugleiste
            FlowLayoutPanel tools = new FlowLayoutPanel();
            tools.Dock = DockStyle.Top;
            tools.Height = 32;
            tools.Padding = new Padding(4, 2, 4, 0);
            tools.Controls.Add(MakeTool("Kopieren \u2192  (F5)", delegate { CopySelected(localPane, remotePane); }));
            tools.Controls.Add(MakeTool("\u2190 Kopieren", delegate { CopySelected(remotePane, localPane); }));
            tools.Controls.Add(MakeTool("Neuer Ordner (F7)", delegate { NewFolder(ActivePane()); }));
            tools.Controls.Add(MakeTool("Umbenennen (F2)", delegate { RenameSelected(ActivePane()); }));
            tools.Controls.Add(MakeTool("L\u00f6schen (Entf)", delegate { DeleteSelected(ActivePane()); }));
            tools.Controls.Add(MakeTool("Aktualisieren", delegate { localPane.Refresh2(); remotePane.Refresh2(); }));

            // --- Zwei Fenster
            SplitContainer split = new SplitContainer();
            split.Dock = DockStyle.Fill;
            localPane = new FilePane("Dieser PC");
            localPane.Dock = DockStyle.Fill;
            remotePane = new FilePane("DOS-Rechner (nicht verbunden)");
            remotePane.Dock = DockStyle.Fill;
            split.Panel1.Controls.Add(localPane);
            split.Panel2.Controls.Add(remotePane);
            localPane.Activated += delegate { SetActive(localPane); };
            remotePane.Activated += delegate { SetActive(remotePane); };
            localPane.MenuCommand += OnMenu;
            remotePane.MenuCommand += OnMenu;
            localPane.FilesDropped += delegate(object s, string[] f) { StartCopy(f, localPane.DropTarget, localPane, localPane.DropZipPath, localPane.DropZipBase); };
            remotePane.FilesDropped += delegate(object s, string[] f) { StartCopy(f, remotePane.DropTarget, remotePane, remotePane.DropZipPath, remotePane.DropZipBase); };

            // --- Fortschritt
            progressPanel = new Panel();
            progressPanel.Dock = DockStyle.Bottom;
            progressPanel.Height = 58;
            progressPanel.Visible = false;
            progressLabel = new Label();
            progressLabel.Dock = DockStyle.Top;
            progressLabel.Height = 30;
            progressLabel.Padding = new Padding(4, 2, 4, 0);
            progress = new ProgressBar();
            progress.Dock = DockStyle.Fill;
            progress.Maximum = 1000;
            cancelButton = new Button();
            cancelButton.Text = "Abbrechen";
            cancelButton.Dock = DockStyle.Right;
            cancelButton.Width = 90;
            cancelButton.Click += delegate { if (job != null) job.Cancel = true; };
            Panel pr = new Panel();
            pr.Dock = DockStyle.Fill;
            pr.Padding = new Padding(4, 0, 4, 4);
            pr.Controls.Add(progress);
            pr.Controls.Add(cancelButton);
            progressPanel.Controls.Add(pr);
            progressPanel.Controls.Add(progressLabel);
            progressTimer = new System.Windows.Forms.Timer();
            progressTimer.Interval = 250;
            progressTimer.Tick += delegate { UpdateProgress(); };
            System.Windows.Forms.Timer autoRefresh = new System.Windows.Forms.Timer();
            autoRefresh.Interval = 3000;
            autoRefresh.Tick += delegate
            {
                if (job != null || Control.MouseButtons != MouseButtons.None || WindowState == FormWindowState.Minimized) return;
                if (mountedDrive.Length > 0) remotePane.SoftRefresh();
                localPane.SoftRefresh();
            };
            autoRefresh.Start();
            Activated += delegate { if (job == null && mountedDrive.Length > 0) remotePane.SoftRefresh(); };

            Controls.Add(split);
            Controls.Add(progressPanel);
            Controls.Add(tools);
            Controls.Add(opts);
            Controls.Add(top);

            Load += delegate
            {
                split.SplitterDistance = split.Width / 2;
                string lp = settings.LocalPath;
                if (lp.Length == 0 || !Directory.Exists(lp))
                    lp = Environment.GetFolderPath(Environment.SpecialFolder.Desktop);
                localPane.Navigate(lp);
                // Schon verbunden (z. B. von frueher)?
                string d = settings.Drive;
                if (d.Length >= 2 && IsNfsDrive(d)) SetConnected(d);
            };
            FormClosing += OnClosing;
            KeyDown += OnKey;
        }

        static ComboBox MakeSizeBox(int value)
        {
            ComboBox c = new ComboBox();
            c.DropDownStyle = ComboBoxStyle.DropDownList;
            c.Width = 48;
            c.Margin = new Padding(2, 2, 6, 0);
            c.Items.AddRange(new object[] { "1", "2", "4", "8" });
            int i = c.Items.IndexOf(value.ToString());
            c.SelectedIndex = i >= 0 ? i : 3;
            return c;
        }

        static Label MakeLabel(string text)
        {
            Label l = new Label();
            l.Text = text;
            l.AutoSize = true;
            l.Margin = new Padding(6, 6, 2, 0);
            return l;
        }

        static Button MakeTool(string text, EventHandler click)
        {
            Button b = new Button();
            b.Text = text;
            b.AutoSize = true;
            b.Click += click;
            return b;
        }

        FilePane activePane;

        FilePane ActivePane()
        {
            if (remotePane.ContainsFocus) return remotePane;
            if (localPane.ContainsFocus) return localPane;
            return activePane != null ? activePane : localPane;
        }

        void SetActive(FilePane p)
        {
            activePane = p;
            localPane.Title.ForeColor = p == localPane ? SystemColors.HotTrack : SystemColors.ControlText;
            remotePane.Title.ForeColor = p == remotePane ? SystemColors.HotTrack : SystemColors.ControlText;
        }

        void OnMenu(object sender, string cmd)
        {
            FilePane p = (FilePane)sender;
            SetActive(p);
            if (cmd == "mkdir") NewFolder(p);
            else if (cmd == "rename") RenameSelected(p);
            else if (cmd == "delete") DeleteSelected(p);
        }

        void OnKey(object sender, KeyEventArgs e)
        {
            if (e.KeyCode == Keys.F5)
            {
                if (ActivePane() == localPane) CopySelected(localPane, remotePane);
                else CopySelected(remotePane, localPane);
                e.Handled = true;
            }
            else if (e.KeyCode == Keys.F7) { NewFolder(ActivePane()); e.Handled = true; }
            else if (e.KeyCode == Keys.Delete && !(ActiveControl is TextBox) && !localPane.Editing && !remotePane.Editing) { DeleteSelected(ActivePane()); e.Handled = true; }
        }

        void SetStatus(string s)
        {
            statusLabel.Text = s;
            statusLabel.Refresh();
        }

        void FillDrives()
        {
            driveBox.Items.Clear();
            HashSet<char> used = new HashSet<char>();
            foreach (DriveInfo d in DriveInfo.GetDrives()) used.Add(char.ToUpperInvariant(d.Name[0]));
            string want = settings.Drive.Length > 0 ? settings.Drive.Substring(0, 1).ToUpperInvariant() : "Z";
            for (char c = 'Z'; c >= 'D'; c--)
            {
                if (!used.Contains(c) || c.ToString() == want) driveBox.Items.Add(c + ":");
            }
            int i = driveBox.Items.IndexOf(want + ":");
            driveBox.SelectedIndex = i >= 0 ? i : (driveBox.Items.Count > 0 ? 0 : -1);
        }

        static bool IsNfsDrive(string drive)
        {
            try
            {
                DriveInfo di = new DriveInfo(drive.Substring(0, 1));
                return di.DriveType == DriveType.Network && di.IsReady;
            }
            catch (Exception) { return false; }
        }

        // --- Freigaben abfragen
        void LoadShares()
        {
            string ip = ipBox.Text.Trim();
            IPAddress dummy;
            if (!IPAddress.TryParse(ip, out dummy))
            {
                MessageBox.Show(this, "Bitte die IP-Adresse des DOS-Rechners eingeben.", "DoShare");
                return;
            }
            SetStatus("Frage Freigaben ab ...");
            Cursor = Cursors.WaitCursor;
            try
            {
                List<string> l = NfsExports.Query(ip);
                shareBox.Items.Clear();
                foreach (string s in l) shareBox.Items.Add(s.TrimStart('/'));
                if (shareBox.Items.Count > 0)
                {
                    int i = shareBox.Items.IndexOf(settings.Share);
                    shareBox.SelectedIndex = i >= 0 ? i : 0;
                }
                SetStatus(l.Count + " Freigabe(n) gefunden");
            }
            catch (Exception ex)
            {
                SetStatus("");
                MessageBox.Show(this, "DOS-Rechner antwortet nicht:\n" + ex.Message +
                    "\n\nL\u00e4uft DOSHARE und stimmt die IP?", "DoShare", MessageBoxButtons.OK, MessageBoxIcon.Warning);
            }
            Cursor = Cursors.Default;
        }

        // --- mount / umount
        static string ToolPath(string exe)
        {
            string sys = Environment.SystemDirectory;
            if (!Environment.Is64BitProcess && Environment.Is64BitOperatingSystem)
                sys = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "Sysnative");
            return Path.Combine(sys, exe);
        }

        static int RunTool(string exe, string args, out string output)
        {
            ProcessStartInfo psi = new ProcessStartInfo(ToolPath(exe), args);
            psi.UseShellExecute = false;
            psi.CreateNoWindow = true;
            psi.RedirectStandardOutput = true;
            psi.RedirectStandardError = true;
            psi.StandardOutputEncoding = Encoding.GetEncoding(850);
            psi.StandardErrorEncoding = Encoding.GetEncoding(850);
            using (Process p = Process.Start(psi))
            {
                string o = p.StandardOutput.ReadToEnd();
                string e = p.StandardError.ReadToEnd();
                if (!p.WaitForExit(60000)) { try { p.Kill(); } catch (Exception) { } }
                output = (o + "\n" + e).Trim();
                return p.ExitCode;
            }
        }

        void Connect()
        {
            string ip = ipBox.Text.Trim();
            string share = shareBox.Text.Trim().TrimStart('/');
            string drive = driveBox.Text;
            if (ip.Length == 0 || share.Length == 0 || drive.Length == 0)
            {
                MessageBox.Show(this, "Bitte IP, Freigabe und Laufwerk ausw\u00e4hlen.", "DoShare");
                return;
            }
            if (!File.Exists(ToolPath("mount.exe")))
            {
                MessageBox.Show(this, "Der \"Client f\u00fcr NFS\" ist nicht installiert.\n\n" +
                    "Systemsteuerung > Programme > Windows-Features aktivieren oder deaktivieren >\n" +
                    "\"Dienste f\u00fcr NFS\" > \"Client f\u00fcr NFS\".", "DoShare", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }
            if (IsNfsDrive(drive))
            {
                string o0;
                RunTool("umount.exe", "-f " + drive, out o0);
            }
            SetStatus("Verbinde ...");
            Cursor = Cursors.WaitCursor;
            string output;
            int rsize = int.Parse(rBox.Text), wsize = int.Parse(wBox.Text), tmo = int.Parse(toBox.Text);
            int rc = RunTool("mount.exe", "-o anon,nolock,rsize=" + rsize + ",wsize=" + wsize +
                ",timeout=" + tmo + ",retry=3 \\\\" + ip + "\\" + share + " " + drive, out output);
            Cursor = Cursors.Default;
            if (rc != 0 || !Directory.Exists(drive + "\\"))
            {
                SetStatus("");
                MessageBox.Show(this, "Verbinden fehlgeschlagen:\n\n" + output +
                    "\n\nHinweis: Der NFS-Client muss einmalig auf UDP umgestellt sein (als Administrator):\n" +
                    "nfsadmin client config protocol=UDP", "DoShare", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }
            settings.Ip = ip;
            settings.Share = share;
            settings.Drive = drive;
            settings.Rsize = rsize;
            settings.Wsize = wsize;
            settings.Timeout = tmo;
            settings.Save();
            SetConnected(drive);
        }

        void SetConnected(string drive)
        {
            mountedDrive = drive;
            connectButton.Text = "Trennen";
            ipBox.Enabled = shareBox.Enabled = driveBox.Enabled = listButton.Enabled = rBox.Enabled = wBox.Enabled = toBox.Enabled = false;
            if (ipBox.Text.Length == 0) ipBox.Text = settings.Ip;
            if (shareBox.Text.Length == 0) shareBox.Text = settings.Share;
            remotePane.Title.Text = "DOS-Rechner  \\\\" + settings.Ip + "\\" + settings.Share + "  (" + drive + ")";
            remotePane.Navigate(drive + "\\");
            SetStatus("Verbunden");
        }

        void Disconnect()
        {
            if (job != null) { MessageBox.Show(this, "Bitte erst den Kopiervorgang beenden.", "DoShare"); return; }
            string output;
            Cursor = Cursors.WaitCursor;
            RunTool("umount.exe", "-f " + mountedDrive, out output);
            Cursor = Cursors.Default;
            mountedDrive = "";
            connectButton.Text = "Verbinden";
            ipBox.Enabled = shareBox.Enabled = driveBox.Enabled = listButton.Enabled = rBox.Enabled = wBox.Enabled = toBox.Enabled = true;
            remotePane.Title.Text = "DOS-Rechner (nicht verbunden)";
            remotePane.Clear();
            FillDrives();
            SetStatus("Getrennt");
        }

        void OnClosing(object sender, FormClosingEventArgs e)
        {
            if (job != null)
            {
                if (MessageBox.Show(this, "Es wird noch kopiert. Abbrechen und beenden?", "DoShare",
                    MessageBoxButtons.YesNo, MessageBoxIcon.Question) != DialogResult.Yes) { e.Cancel = true; return; }
                job.Cancel = true;
                if (jobThread != null) jobThread.Join(5000);
                job = null;
            }
            settings.UnmountOnExit = unmountCheck.Checked;
            if (localPane.CurrentPath.Length > 0) settings.LocalPath = localPane.CurrentPath;
            settings.Save();
            if (unmountCheck.Checked && mountedDrive.Length > 0)
            {
                string o;
                RunTool("umount.exe", "-f " + mountedDrive, out o);
            }
        }

        // --- Dateioperationen
        void CopySelected(FilePane from, FilePane to)
        {
            if (to.CurrentPath.Length == 0) { MessageBox.Show(this, "Bitte zuerst verbinden.", "DoShare"); return; }
            if (to.InZip) { ZipReadOnly(); return; }
            string[] p = from.SelectedPaths();
            if (p.Length == 0) return;
            StartCopy(p, to.CurrentPath, to, from.InZip ? from.ZipPath : null, from.ZipDir);
        }

        void ZipReadOnly()
        {
            MessageBox.Show(this, "ZIP-Archive k\u00f6nnen hier nur ge\u00f6ffnet und daraus kopiert werden.", "DoShare");
        }

        void StartCopy(string[] sources, string target, FilePane targetPane, string zipPath, string zipBase)
        {
            if (job != null) { MessageBox.Show(this, "Es l\u00e4uft bereits ein Kopiervorgang.", "DoShare"); return; }
            if (string.IsNullOrEmpty(target)) return;
            job = new CopyJob();
            job.Sources = sources;
            job.Target = target;
            job.ZipPath = zipPath;
            job.ZipBase = zipBase ?? "";
            job.AskOverwrite = AskOverwrite;
            jobTargetPane = targetPane;
            progress.Value = 0;
            progressLabel.Text = "Starte ...";
            progressPanel.Visible = true;
            progressTimer.Start();
            CopyJob j = job;
            jobThread = new Thread(delegate() { j.Run(); });
            jobThread.IsBackground = true;
            jobThread.Start();
        }

        DialogResult AskOverwrite(string path)
        {
            DialogResult r = DialogResult.Cancel;
            Invoke(new MethodInvoker(delegate
            {
                using (OverwriteDialog d = new OverwriteDialog(path)) r = d.ShowDialog(this);
            }));
            return r;
        }

        void UpdateProgress()
        {
            if (job == null) return;
            long done = Interlocked.Read(ref job.DoneBytes);
            double sec = job.Watch.Elapsed.TotalSeconds;
            double speed = sec > 0.5 ? done / sec : 0;
            string eta = "";
            if (speed > 0 && job.TotalBytes > done)
            {
                TimeSpan t = TimeSpan.FromSeconds((job.TotalBytes - done) / speed);
                eta = ", noch ca. " + (t.TotalHours >= 1 ? ((int)t.TotalHours) + ":" + t.ToString("mm\\:ss") : t.ToString("mm\\:ss"));
            }
            progress.Value = job.TotalBytes > 0 ? (int)Math.Min(1000, done * 1000 / job.TotalBytes) : 0;
            progressLabel.Text = "Datei " + Math.Min(job.DoneFiles + 1, Math.Max(job.TotalFiles, 1)) + " von " + job.TotalFiles + ": " +
                Path.GetFileName(job.CurrentFile) + "\n" +
                FilePane.FormatSize(done) + " von " + FilePane.FormatSize(job.TotalBytes) +
                (speed > 0 ? "  \u2013  " + FilePane.FormatSize((long)speed) + "/s" : "") + eta;

            if (!jobThread.IsAlive)
            {
                progressTimer.Stop();
                CopyJob j = job;
                job = null;
                progressPanel.Visible = false;
                if (jobTargetPane != null) jobTargetPane.Refresh2();
                string msg;
                if (j.Error != null)
                {
                    MessageBox.Show(this, "Fehler beim Kopieren:\n" + j.Error, "DoShare", MessageBoxButtons.OK, MessageBoxIcon.Error);
                    msg = "Kopieren mit Fehler beendet";
                }
                else if (j.Cancel) msg = "Kopieren abgebrochen";
                else
                {
                    double s = j.Watch.Elapsed.TotalSeconds;
                    msg = j.DoneFiles + " Datei(en), " + FilePane.FormatSize(j.DoneBytes) + " in " + s.ToString("0.0") + " s" +
                        (s > 0.1 ? " (" + FilePane.FormatSize((long)(j.DoneBytes / s)) + "/s)" : "");
                }
                SetStatus(msg);
            }
        }

        void NewFolder(FilePane pane)
        {
            if (pane.CurrentPath.Length == 0)
            {
                MessageBox.Show(this, "Bitte zuerst mit dem DOS-Rechner verbinden.", "DoShare");
                return;
            }
            if (pane.InZip) { ZipReadOnly(); return; }
            string name = InputDialog.Ask(this, "Neuer Ordner", "Name des neuen Ordners:", "Neuer Ordner");
            if (string.IsNullOrEmpty(name)) return;
            try { Directory.CreateDirectory(Path.Combine(pane.CurrentPath, name)); }
            catch (Exception ex) { MessageBox.Show(this, "Ordner kann nicht angelegt werden:\n" + ex.Message, "DoShare"); }
            pane.Refresh2();
        }

        void RenameSelected(FilePane pane)
        {
            if (pane.InZip) { ZipReadOnly(); return; }
            if (pane.Lv.SelectedItems.Count == 1 && pane.Lv.SelectedItems[0].Tag != null)
                pane.Lv.SelectedItems[0].BeginEdit();
        }

        void DeleteSelected(FilePane pane)
        {
            if (pane.InZip) { ZipReadOnly(); return; }
            string[] p = pane.SelectedPaths();
            if (p.Length == 0) return;
            string what = p.Length == 1 ? "\"" + Path.GetFileName(p[0]) + "\"" : p.Length + " Elemente";
            if (MessageBox.Show(this, what + " wirklich l\u00f6schen?", "DoShare",
                MessageBoxButtons.YesNo, MessageBoxIcon.Question) != DialogResult.Yes) return;
            Cursor = Cursors.WaitCursor;
            try
            {
                foreach (string s in p)
                {
                    if (Directory.Exists(s)) DeleteDir(s);
                    else { File.SetAttributes(s, FileAttributes.Normal); File.Delete(s); }
                }
            }
            catch (Exception ex) { MessageBox.Show(this, "L\u00f6schen fehlgeschlagen:\n" + ex.Message, "DoShare"); }
            Cursor = Cursors.Default;
            pane.Refresh2();
        }

        static void DeleteDir(string dir)
        {
            foreach (string f in Directory.GetFiles(dir)) { File.SetAttributes(f, FileAttributes.Normal); File.Delete(f); }
            foreach (string d in Directory.GetDirectories(dir)) DeleteDir(d);
            Directory.Delete(dir);
        }
    }

    // ------------------------------------------------------------------
    // Kleine Dialoge
    // ------------------------------------------------------------------
    class OverwriteDialog : Form
    {
        public OverwriteDialog(string path)
        {
            Text = "Datei existiert bereits";
            FormBorderStyle = FormBorderStyle.FixedDialog;
            MaximizeBox = MinimizeBox = false;
            StartPosition = FormStartPosition.CenterParent;
            ClientSize = new Size(480, 110);
            Label l = new Label();
            l.Text = "Die Datei existiert bereits:\n" + path + "\n\n\u00dcberschreiben?";
            l.SetBounds(12, 8, 456, 60);
            Controls.Add(l);
            AddButton("Ja", DialogResult.Yes, 12);
            AddButton("Ja, alle", DialogResult.Retry, 102);
            AddButton("Nein", DialogResult.No, 192);
            AddButton("Nein, alle", DialogResult.Ignore, 282);
            AddButton("Abbrechen", DialogResult.Cancel, 372);
        }

        void AddButton(string text, DialogResult r, int x)
        {
            Button b = new Button();
            b.Text = text;
            b.DialogResult = r;
            b.SetBounds(x, 74, 86, 26);
            Controls.Add(b);
            if (r == DialogResult.Cancel) CancelButton = b;
            if (r == DialogResult.Yes) AcceptButton = b;
        }
    }

    static class InputDialog
    {
        public static string Ask(IWin32Window owner, string title, string prompt, string value)
        {
            using (Form f = new Form())
            {
                f.Text = title;
                f.FormBorderStyle = FormBorderStyle.FixedDialog;
                f.MaximizeBox = f.MinimizeBox = false;
                f.StartPosition = FormStartPosition.CenterParent;
                f.ClientSize = new Size(340, 100);
                Label l = new Label();
                l.Text = prompt;
                l.SetBounds(12, 10, 316, 18);
                TextBox t = new TextBox();
                t.Text = value;
                t.SetBounds(12, 32, 316, 22);
                Button ok = new Button();
                ok.Text = "OK";
                ok.DialogResult = DialogResult.OK;
                ok.SetBounds(172, 64, 75, 26);
                Button cancel = new Button();
                cancel.Text = "Abbrechen";
                cancel.DialogResult = DialogResult.Cancel;
                cancel.SetBounds(253, 64, 75, 26);
                f.Controls.AddRange(new Control[] { l, t, ok, cancel });
                f.AcceptButton = ok;
                f.CancelButton = cancel;
                return f.ShowDialog(owner) == DialogResult.OK ? t.Text.Trim() : null;
            }
        }
    }
}
