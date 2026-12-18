// Windows Forms and CLR 2.0 only. No scan or file creation on startup.
using System;
using System.ComponentModel;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Text;
using System.Windows.Forms;

namespace NemesLegacy
{
    internal sealed class MainWindow : Form
    {
        private const string Title = "NemesIIS Local | Legacy";
        private const string Scope = "仅限基础检查，缺少已核实的补丁基线。 / Limited check. No verified patch baseline.";
        private const string Net = Check.FrameworkId + "   ·   .NET Framework";
        private const string Iis = Check.IisId + "   ·   Windows IIS";
        private const string Trace = "入侵线索与检查范围 / Indicators and coverage";
        private const string Coverage = "仅检查近 7 天部分日志及当前进程，零命中不能排除入侵。\r\n" +
            "Selected logs from the last seven days and live processes only. Zero hits cannot rule out compromise.";
        private const string Advice = "处置建议 / Next steps";
        private const string Overall = "综合结论 / Overall";
        private static readonly Color Navy = Color.FromArgb(20, 45, 67);
        private static readonly Color Teal = Color.FromArgb(0, 108, 101);
        private static readonly Color Paper = Color.FromArgb(240, 245, 249);
        private readonly BackgroundWorker worker = new BackgroundWorker();
        private readonly TabControl tabs = new TabControl();
        private readonly TabPage overview = new TabPage("概览 / Overview");
        private readonly TabPage details = new TabPage("检查明细 / Evidence");
        private readonly ListView rows = new ListView();
        private readonly TextBox detail = new TextBox();
        private readonly TextBox status = new TextBox();
        private readonly Button scan = new Button();
        private readonly Button copy = new Button();
        private readonly Button export = new Button();
        private readonly Font strong;
        private readonly Font brand;
        private CheckResult result;

        internal MainWindow()
        {
            SuspendLayout();
            Text = Title + " | Ready";
            StartPosition = FormStartPosition.CenterScreen;
            AutoScaleMode = AutoScaleMode.None;
            Font = new Font("Segoe UI", 9f);
            strong = new Font(Font, FontStyle.Bold);
            brand = new Font(Font.FontFamily, 13f, FontStyle.Bold);
            BackColor = Paper;
            ForeColor = Navy;
            Rectangle area = Screen.FromControl(this).WorkingArea;
            MinimumSize = new Size(Math.Min(U(700), area.Width), Math.Min(U(460), area.Height));
            Size = new Size(Math.Min(U(936), area.Width), Math.Min(U(600), area.Height));

            Panel header = new Panel();
            header.Dock = DockStyle.Top;
            header.BackColor = Navy;
            header.Height = U(68);
            header.Padding = new Padding(U(18), U(12), U(18), U(12));
            Label name = Caption("NemesIIS Local   ·   旧版系统 / Legacy   v" + Program.Version, brand, Color.White);
            name.Dock = DockStyle.Fill;
            name.TextAlign = ContentAlignment.MiddleLeft;
            header.Controls.Add(name);
            AddButton(header, scan, "开始检查 / Start check", 196, true);
            AcceptButton = scan;

            Label warning = Caption(Scope, strong, Color.FromArgb(118, 70, 12));
            warning.BackColor = Color.FromArgb(255, 245, 220);
            warning.Dock = DockStyle.Top;
            warning.Padding = new Padding(U(16), 0, U(16), 0);
            warning.TextAlign = ContentAlignment.MiddleLeft;
            warning.Height = U(42);

            Panel footer = new Panel();
            footer.BackColor = Color.White;
            footer.Dock = DockStyle.Bottom;
            footer.Height = U(64);
            footer.Padding = new Padding(U(14), U(12), U(14), U(12));
            ReadOnlyText(status);
            status.Dock = DockStyle.Fill;
            status.ScrollBars = ScrollBars.None;
            status.WordWrap = false;
            status.Text = "准备就绪 / Ready\r\n按 Enter 开始检查 / Press Enter to start";
            footer.Controls.Add(status);
            AddButton(footer, copy, "复制结果 / Copy results", 154, false);
            Panel gap = new Panel();
            gap.Dock = DockStyle.Right;
            gap.Width = U(8);
            footer.Controls.Add(gap);
            AddButton(footer, export, "生成并查看报告 / Export & view   F8", 246, true);
            export.UseMnemonic = false;
            copy.Enabled = export.Enabled = false;

            Panel body = new Panel();
            body.Dock = DockStyle.Fill;
            body.Padding = new Padding(U(12));
            tabs.Dock = DockStyle.Fill;
            tabs.Padding = new Point(U(14), U(6));
            overview.BackColor = Paper;
            overview.AutoScroll = true;
            details.BackColor = Color.White;
            details.Padding = new Padding(U(8));
            tabs.TabPages.Add(overview);
            tabs.TabPages.Add(details);
            body.Controls.Add(tabs);
            BuildEvidence();
            Controls.Add(body);
            Controls.Add(footer);
            Controls.Add(warning);
            Controls.Add(header);

            scan.Click += delegate { Start(false); };
            copy.Click += delegate { CopyResults(); };
            export.Click += delegate { Start(true); };
            worker.DoWork += Run;
            worker.RunWorkerCompleted += Completed;
            overview.SizeChanged += delegate { LayoutCards(); };
            FormClosing += delegate(object sender, FormClosingEventArgs e) {
                if (worker.IsBusy && e.CloseReason == CloseReason.UserClosing) e.Cancel = true;
            };
            ResumeLayout(true);
            ShowCards("点击“开始检查”读取本机配置。 / Select Start check to read local settings.");
        }

        // Size controls relative to the selected system DPI, including on small remote desktops.
        private int U(int units) { return (units * Font.Height + 7) / 15; }

        private static Label Caption(string text, Font font, Color color)
        {
            Label label = new Label();
            label.UseMnemonic = false;
            label.Text = text;
            label.Font = font;
            label.ForeColor = color;
            return label;
        }

        private void AddButton(Control parent, Button button, string text, int width, bool primary)
        {
            button.Dock = DockStyle.Right;
            button.Text = text;
            button.Width = U(width);
            button.BackColor = primary ? Teal : Paper;
            button.ForeColor = primary ? Color.White : Navy;
            if (primary) button.EnabledChanged += delegate { button.BackColor = button.Enabled ? Teal : Paper; };
            button.FlatStyle = FlatStyle.Flat;
            button.FlatAppearance.BorderSize = 0;
            parent.Controls.Add(button);
        }

        private static void ReadOnlyText(TextBox box)
        {
            box.Multiline = true;
            box.ReadOnly = true;
            box.BorderStyle = BorderStyle.None;
            box.ForeColor = Navy;
            box.BackColor = Color.White;
            box.ScrollBars = ScrollBars.Vertical;
        }

        private void BuildEvidence()
        {
            rows.View = View.Details;
            rows.Dock = DockStyle.Fill;
            rows.HeaderStyle = ColumnHeaderStyle.Nonclickable;
            rows.FullRowSelect = true;
            rows.MultiSelect = false;
            rows.HideSelection = false;
            rows.Columns.Add("范围 / Section", U(164));
            rows.Columns.Add("检查项 / Check", U(210));
            rows.Columns.Add("结果与依据 / Evidence", U(264));
            rows.SizeChanged += delegate {
                rows.Columns[2].Width = Math.Max(U(210), rows.ClientSize.Width -
                    rows.Columns[0].Width - rows.Columns[1].Width - SystemInformation.VerticalScrollBarWidth - U(5));
            };
            ReadOnlyText(detail);
            detail.Dock = DockStyle.Bottom;
            detail.Height = U(84);
            rows.SelectedIndexChanged += delegate {
                if (rows.SelectedItems.Count == 0) return;
                ListViewItem item = rows.SelectedItems[0];
                detail.Text = item.Text + "   ·   " + item.SubItems[1].Text + "\r\n" + item.SubItems[2].Text;
            };
            details.Controls.Add(rows);
            details.Controls.Add(detail);
        }

        private void ShowCards(string message)
        {
            rows.BeginUpdate();
            rows.Items.Clear();
            if (result != null)
            {
                foreach (Row row in result.Rows)
                {
                    ListViewItem item = new ListViewItem(new string[] { row.Section, row.Name, row.Value });
                    if (rows.Items.Count % 2 == 1) item.BackColor = Paper;
                    rows.Items.Add(item);
                }
            }
            rows.EndUpdate();
            detail.Text = rows.Items.Count == 0 ? message :
                "选择一行查看完整依据。 / Select a row to inspect its full text.";
            details.Text = "检查明细 / Evidence   (" + rows.Items.Count + ")";
            string waiting = "尚无结果 / No result yet";
            string[] names = { Overall, Net, Iis, Trace, Advice };
            string[] values = result == null
                ? new string[] { message, waiting, waiting,
                    Coverage,
                    "仅在点击生成报告或按 F8 时保存。 / Reports are saved only on request." }
                : new string[] { result.Headline, result.Framework, result.Iis, result.Traces + "\r\n" + Coverage, result.Advice };
            overview.SuspendLayout();
            while (overview.Controls.Count > 0) overview.Controls[0].Dispose();
            for (int i = 0; i < names.Length; i++)
            {
                Panel card = new Panel();
                card.BackColor = Color.White;
                card.Controls.Add(Caption(names[i], strong, Teal));
                card.Controls.Add(Caption(values[i], i == 0 ? strong : Font, Navy));
                overview.Controls.Add(card);
            }
            overview.AutoScrollPosition = Point.Empty;
            LayoutCards();
            overview.ResumeLayout(true);
        }

        private int PositionCard(int index, int x, int y, int width)
        {
            Control card = overview.Controls[index];
            int margin = U(12), top = U(9);
            foreach (Control label in card.Controls)
            {
                int w = width - 2 * margin;
                int h = TextRenderer.MeasureText(label.Text, label.Font, new Size(w, Int32.MaxValue),
                    TextFormatFlags.WordBreak | TextFormatFlags.NoPrefix).Height + U(3);
                label.SetBounds(margin, top, w, h);
                top += h;
            }
            card.SetBounds(x, y, width, top + U(7));
            return card.Height;
        }

        private void LayoutCards()
        {
            if (overview.Controls.Count != 5) return;
            int gap = U(8);
            int width = overview.Width - gap * 2 - SystemInformation.VerticalScrollBarWidth;
            if (width < U(260)) return;
            Point scroll = overview.AutoScrollPosition;
            int x = gap + scroll.X, y = gap + scroll.Y;
            y += PositionCard(0, x, y, width) + gap;
            if (width >= U(700))
            {
                int half = (width - gap) / 2;
                int left = PositionCard(1, x, y, half);
                int right = PositionCard(2, x + half + gap, y, width - half - gap);
                overview.Controls[1].Height = overview.Controls[2].Height = Math.Max(left, right);
                y += Math.Max(left, right) + gap;
            }
            else
            {
                y += PositionCard(1, x, y, width) + gap;
                y += PositionCard(2, x, y, width) + gap;
            }
            y += PositionCard(3, x, y, width) + gap;
            PositionCard(4, x, y, width);
        }

        protected override bool ProcessCmdKey(ref Message msg, Keys keyData)
        {
            if (keyData == Keys.F8) { export.PerformClick(); return true; }
            return base.ProcessCmdKey(ref msg, keyData);
        }

        private void Start(bool saving)
        {
            if (worker.IsBusy || (saving && result == null)) return;
            scan.Enabled = copy.Enabled = export.Enabled = false;
            UseWaitCursor = true;
            if (saving)
            {
                status.Text = "正在生成报告… / Generating report…";
                worker.RunWorkerAsync(result);
            }
            else
            {
                Text = Title + " | Scanning";
                result = null;
                tabs.SelectedIndex = 0;
                status.Text = "正在读取本机信息… / Reading local data…";
                ShowCards(status.Text);
                worker.RunWorkerAsync();
            }
        }

        private static void Run(object sender, DoWorkEventArgs e)
        {
            CheckResult data = e.Argument as CheckResult;
            if (data == null) e.Result = Check.Run();
            else
            {
                string path = Reports.Save(data);
                if (!SafePath.Local(path) || !String.Equals(Path.GetFileName(path), "report.html", StringComparison.OrdinalIgnoreCase))
                    throw new IOException();
                e.Result = path;
            }
        }

        private void Completed(object sender, RunWorkerCompletedEventArgs e)
        {
            UseWaitCursor = false;
            scan.Enabled = true;
            if (result == null)
            {
                if (e.Error != null)
                {
                    Text = Title + " | Error";
                    status.Text = "检查失败 / Check failed";
                    ShowCards("无法完成检查，请核对本机访问权限后重试。 / Check local permissions and try again.");
                    return;
                }
                result = (CheckResult)e.Result;
                ShowCards(null);
                scan.Text = "重新检查 / Rescan";
                Text = Title + " | Results";
                status.Text = "检查完成，尚未保存。\r\nCheck complete. No report saved.";
            }
            else if (e.Error != null)
            {
                status.Text = "无法保存报告，请检查目录权限。\r\nCannot save. Check folder permissions.";
            }
            else
            {
                Text = Title + " | Exported";
                OpenReport((string)e.Result);
            }
            copy.Enabled = export.Enabled = true;
        }

        private void OpenReport(string report)
        {
            status.Text = "报告已保存 / Report saved\r\n" + report;
            try
            {
                ProcessStartInfo start = new ProcessStartInfo(report);
                start.UseShellExecute = true;
                using (Process process = Process.Start(start)) { }
            }
            catch (Exception)
            {
                status.Text = "请手动打开 / Open manually\r\n" + report;
            }
        }

        private void CopyResults()
        {
            if (result == null) return;
            StringBuilder text = new StringBuilder();
            text.AppendLine(Title + "  v" + Program.Version).AppendLine(Scope);
            text.AppendLine(Overall).AppendLine(result.Headline);
            text.AppendLine(Net).AppendLine(result.Framework);
            text.AppendLine(Iis).AppendLine(result.Iis);
            text.AppendLine(Trace).AppendLine(result.Traces).AppendLine(Coverage);
            text.AppendLine(Advice).AppendLine(result.Advice);
            foreach (Row row in result.Rows)
                text.AppendLine("[" + row.Section + "] " + row.Name + "  " + row.Value);
            try
            {
                Clipboard.SetText(text.ToString());
                status.Text = "结果和检查明细已复制。\r\nResults and evidence copied.";
            }
            catch (Exception)
            {
                status.Text = "无法访问剪贴板，请重试。\r\nClipboard unavailable. Please retry.";
            }
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                worker.Dispose();
                strong.Dispose();
                brand.Dispose();
            }
            base.Dispose(disposing);
        }
    }
}
