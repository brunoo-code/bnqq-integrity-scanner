using System;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Windows.Forms;

namespace Bnqq {
  public class TraceWindow : Form {
    readonly Button scan = new Button(), report = new Button(), folder = new Button();
    string selectedFolder = "";
    readonly ProgressBar progress = new ProgressBar();
    readonly TextBox log = new TextBox();
    readonly CheckBox consent = new CheckBox();
    readonly CheckBox deep = new CheckBox(), community = new CheckBox(), multigame = new CheckBox();
    readonly CheckBox authorSources = new CheckBox();
    readonly Label sources = new Label();
    readonly Label state = new Label();
    readonly Label totals = new Label();
    Process worker;
    bool collectionGaps, analysisComplete;
    public TraceWindow() {
      Text = "BNQQ Trace v0.4 preview"; Size = new Size(980,880); MinimumSize = new Size(760,770);
      StartPosition = FormStartPosition.CenterScreen; BackColor = Color.FromArgb(11,16,24);
      ForeColor = Color.FromArgb(226,235,245); Font = new Font("Segoe UI",11);
      var title = new Label { Text="BNQQ / TRACE", Font=new Font("Segoe UI",26,FontStyle.Bold), ForeColor=Color.FromArgb(103,232,208), Dock=DockStyle.Top,Height=76,Padding=new Padding(24,18,0,0) };
      var intro = new Label { Text="Inspect drivers, persistence and file integrity. Review evidence locally.",Dock=DockStyle.Top,Height=45,Padding=new Padding(24,6,0,0) };
      consent.Text="I own this PC or have permission to collect integrity evidence."; consent.Dock=DockStyle.Top; consent.Height=44; consent.Padding=new Padding(24,0,0,0);
      var options = new FlowLayoutPanel { Dock=DockStyle.Top, Height=134, Padding=new Padding(24,0,16,0), FlowDirection=FlowDirection.TopDown, WrapContents=false };
      deep.Text="Deep collection: accessible game modules and Code Integrity events"; deep.AutoSize=true;
      community.Text="FiveM source-reported hashes (optional; no independent sample validation)"; community.AutoSize=true;
      multigame.Text="Multi-game loader (source-reported; Valorant payload unverified)"; multigame.AutoSize=true;
      authorSources.Text="Historical game source identity (does not prove use or current functionality)"; authorSources.AutoSize=true; authorSources.Checked=true;
      options.Controls.Add(deep); options.Controls.Add(community); options.Controls.Add(multigame); options.Controls.Add(authorSources);
      sources.Dock=DockStyle.Top; sources.Height=32; sources.Padding=new Padding(24,2,0,0); sources.ForeColor=Color.FromArgb(103,232,208);
      UpdateSources();
      var controls = new FlowLayoutPanel { Dock=DockStyle.Top,Height=62,Padding=new Padding(24,8,0,0) };
      scan.Text="Start scan"; scan.Width=160; scan.Height=38; scan.Enabled=false;
      report.Text="Open reports"; report.Width=160; report.Height=38;
      controls.Controls.Add(scan); controls.Controls.Add(report);
      folder.Text="Choose scan folder"; folder.Width=180; folder.Height=38;
      controls.Controls.Add(folder);
      folder.Click += delegate { using(var picker=new FolderBrowserDialog()){if(picker.ShowDialog()==DialogResult.OK){selectedFolder=picker.SelectedPath;state.Text="Additional folder: "+selectedFolder;}} };
      state.Dock=DockStyle.Top; state.Height=42; state.Text="Ready. Reports stay on this computer."; state.Padding=new Padding(24,8,0,0);
      progress.Dock=DockStyle.Top; progress.Height=5;
      totals.Dock=DockStyle.Top; totals.Height=36; totals.Padding=new Padding(24,6,0,0);
      totals.Text="No files inspected yet."; totals.ForeColor=Color.FromArgb(103,232,208);
      log.Multiline=true; log.ReadOnly=true; log.ScrollBars=ScrollBars.Vertical; log.Dock=DockStyle.Fill; log.BackColor=Color.FromArgb(18,28,41); log.ForeColor=ForeColor; log.BorderStyle=BorderStyle.None; log.Font=new Font("Consolas",10);
      Controls.Add(log); Controls.Add(totals); Controls.Add(progress); Controls.Add(state); Controls.Add(controls); Controls.Add(sources); Controls.Add(options); Controls.Add(consent); Controls.Add(intro); Controls.Add(title);
      consent.CheckedChanged += delegate { scan.Enabled=consent.Checked && worker==null; };
      community.CheckedChanged += delegate { UpdateSources(); };
      multigame.CheckedChanged += delegate { UpdateSources(); };
      authorSources.CheckedChanged += delegate { UpdateSources(); };
      scan.Click += delegate { StartScan(); };
      report.Click += delegate { Directory.CreateDirectory(ReportDir); Process.Start("explorer.exe", "\"" + ReportDir + "\""); };
      FormClosing += delegate(object sender,FormClosingEventArgs e) { if(worker!=null){ MessageBox.Show("Please wait for the scan to finish. No processes will be interrupted."); e.Cancel=true; } };
    }
    string ReportDir { get { return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),"BNQQ","Trace","reports"); } }
    int FeedCount(string file) {
      try { return System.Text.RegularExpressions.Regex.Matches(File.ReadAllText(Path.Combine(AppDomain.CurrentDomain.BaseDirectory,"config",file)), "\"sha256\"\\s*:").Count; }
      catch { return -1; }
    }
    void UpdateSources() {
      int drivers=FeedCount("driver-indicators.json"), cheats=FeedCount("community-cheat-indicators.json");
      sources.Text="Driver hashes: "+(drivers<0?"unavailable":drivers.ToString())+" | FiveM: "+(community.Checked?(cheats<0?"unavailable":cheats+" reported"):"off")+" | Multi-game: "+(multigame.Checked?"reported":"off")+" | Historical source: "+(authorSources.Checked?"on":"off");
    }
    void SetOptionsEnabled(bool enabled) { consent.Enabled=enabled; folder.Enabled=enabled; deep.Enabled=enabled; community.Enabled=enabled; multigame.Enabled=enabled; authorSources.Enabled=enabled; scan.Enabled=enabled && consent.Checked; }
    void Append(string s) { if(!IsDisposed && IsHandleCreated) BeginInvoke((Action)delegate {
      log.AppendText(s+Environment.NewLine); state.Text=s.Length>110?s.Substring(0,110):s;
      var count=System.Text.RegularExpressions.Regex.Match(s,@"^\[BNQQ\] (\d+) artifacts, (\d+) inspected files, (\d+) findings\.$");
      if(count.Success) totals.Text=count.Groups[1].Value+" artifacts observed | "+count.Groups[2].Value+" files inspected | "+count.Groups[3].Value+" findings requiring review";
      var file=System.Text.RegularExpressions.Regex.Match(s,@"^\[BNQQ\] File (\d+)/(\d+): ");
      if(file.Success) totals.Text="Inspecting selected files: "+file.Groups[1].Value+" / "+file.Groups[2].Value;
      var gaps=System.Text.RegularExpressions.Regex.Match(s,@"^\[BNQQ\] Coverage gaps: (\d+)$");
      if(gaps.Success) collectionGaps=gaps.Groups[1].Value!="0";
      if(s=="[BNQQ] Analysis status: complete") analysisComplete=true;
    }); }
    void StartScan() {
      string script=Path.Combine(AppDomain.CurrentDomain.BaseDirectory,"Scan-BnqqIntegrity.ps1");
      if(!File.Exists(script)){MessageBox.Show("Keep the supplied scripts next to BNQQ-Trace.exe.");return;}
      try { Directory.CreateDirectory(ReportDir); } catch(Exception e) { MessageBox.Show("Cannot create report folder: "+e.Message); return; }
      SetOptionsEnabled(false); progress.Style=ProgressBarStyle.Marquee; log.Clear(); totals.Text="Collecting context; no files inspected yet."; collectionGaps=false; analysisComplete=false; state.ForeColor=ForeColor;
      string extra="";
      // Preserve a root directory (C:\) while avoiding a trailing escape before a quote.
      if(selectedFolder.Length>0) extra=" -ScanPath \""+selectedFolder.TrimEnd('\\')+"\\.\"";
      if(deep.Checked) extra+=" -Deep";
      if(community.Checked) extra+=" -CommunityCheatIndicators";
      if(multigame.Checked) extra+=" -CommunityMultigameIndicators";
      if(authorSources.Checked) extra+=" -AuthorSourceIndicators";
      var info=new ProcessStartInfo("powershell.exe","-NoProfile -NonInteractive -ExecutionPolicy Bypass -File \""+script+"\" -OutputPath \""+ReportDir+"\""+extra);
      info.UseShellExecute=false; info.CreateNoWindow=true; info.RedirectStandardOutput=true; info.RedirectStandardError=true;
      var current=new Process { StartInfo=info };
      worker=current;
      current.OutputDataReceived += delegate(object s,DataReceivedEventArgs e){if(e.Data!=null)Append(e.Data);};
      current.ErrorDataReceived += delegate(object s,DataReceivedEventArgs e){if(e.Data!=null)Append("Collector: "+e.Data);};
      try {
        current.Start();current.BeginOutputReadLine();current.BeginErrorReadLine();
        // Start waiting after both asynchronous readers exist, including fast-exit failures.
        System.Threading.ThreadPool.QueueUserWorkItem(delegate {
          current.WaitForExit();
          int code=current.ExitCode;
          BeginInvoke((Action)delegate {
            current.Dispose(); worker=null; progress.Style=ProgressBarStyle.Blocks; progress.Value=code==0?100:0;
            state.Text=code!=0?"Scan failed. Review the collector output.":(!analysisComplete?"Analysis incomplete. Do not interpret this scan as clear.":(collectionGaps?"Scan finished with visibility gaps. Review coverage before conclusions.":"Scan finished. Review evidence and attribution; this is not a cheat-free certification."));
            if(code!=0 || !analysisComplete || collectionGaps) state.ForeColor=Color.FromArgb(255,195,100);
            SetOptionsEnabled(true);
          });
        });
      }
      catch(Exception e){current.Dispose();worker=null;SetOptionsEnabled(true);progress.Style=ProgressBarStyle.Blocks;MessageBox.Show(e.Message);}
    }
    [STAThread] public static void Main(){Application.EnableVisualStyles();Application.Run(new TraceWindow());}
  }
}
