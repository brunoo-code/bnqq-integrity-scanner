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
    readonly Label state = new Label();
    Process worker;
    public TraceWindow() {
      Text = "BNQQ Trace"; Size = new Size(980,720); MinimumSize = new Size(760,600);
      StartPosition = FormStartPosition.CenterScreen; BackColor = Color.FromArgb(11,16,24);
      ForeColor = Color.FromArgb(226,235,245); Font = new Font("Segoe UI",11);
      var title = new Label { Text="BNQQ / TRACE", Font=new Font("Segoe UI",26,FontStyle.Bold), ForeColor=Color.FromArgb(103,232,208), Dock=DockStyle.Top,Height=76,Padding=new Padding(24,18,0,0) };
      var intro = new Label { Text="Inspect drivers, persistence and file integrity. Review evidence locally.",Dock=DockStyle.Top,Height=45,Padding=new Padding(24,6,0,0) };
      consent.Text="I own this PC or have permission to collect integrity evidence."; consent.Dock=DockStyle.Top; consent.Height=44; consent.Padding=new Padding(24,0,0,0);
      var controls = new FlowLayoutPanel { Dock=DockStyle.Top,Height=62,Padding=new Padding(24,8,0,0) };
      scan.Text="Start scan"; scan.Width=160; scan.Height=38; scan.Enabled=false;
      report.Text="Open reports"; report.Width=160; report.Height=38;
      controls.Controls.Add(scan); controls.Controls.Add(report);
      folder.Text="Choose scan folder"; folder.Width=180; folder.Height=38;
      controls.Controls.Add(folder);
      folder.Click += delegate { using(var picker=new FolderBrowserDialog()){if(picker.ShowDialog()==DialogResult.OK){selectedFolder=picker.SelectedPath;state.Text="Additional folder: "+selectedFolder;}} };
      state.Dock=DockStyle.Top; state.Height=42; state.Text="Ready. Reports stay on this computer."; state.Padding=new Padding(24,8,0,0);
      progress.Dock=DockStyle.Top; progress.Height=5;
      log.Multiline=true; log.ReadOnly=true; log.ScrollBars=ScrollBars.Vertical; log.Dock=DockStyle.Fill; log.BackColor=Color.FromArgb(18,28,41); log.ForeColor=ForeColor; log.BorderStyle=BorderStyle.None; log.Font=new Font("Consolas",10);
      Controls.Add(log); Controls.Add(progress); Controls.Add(state); Controls.Add(controls); Controls.Add(consent); Controls.Add(intro); Controls.Add(title);
      consent.CheckedChanged += delegate { scan.Enabled=consent.Checked && worker==null; };
      scan.Click += delegate { StartScan(); };
      report.Click += delegate { Directory.CreateDirectory(ReportDir); Process.Start("explorer.exe", "\"" + ReportDir + "\""); };
      FormClosing += delegate(object sender,FormClosingEventArgs e) { if(worker!=null){ MessageBox.Show("Please wait for the scan to finish. No processes will be interrupted."); e.Cancel=true; } };
    }
    string ReportDir { get { return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),"BNQQ","Trace","reports"); } }
    void Append(string s) { if(!IsDisposed) BeginInvoke((Action)delegate { log.AppendText(s+Environment.NewLine); state.Text=s.Length>110?s.Substring(0,110):s; }); }
    void StartScan() {
      string script=Path.Combine(AppDomain.CurrentDomain.BaseDirectory,"Scan-BnqqIntegrity.ps1");
      if(!File.Exists(script)){MessageBox.Show("Keep the supplied scripts next to BNQQ-Trace.exe.");return;}
      Directory.CreateDirectory(ReportDir); scan.Enabled=false; consent.Enabled=false; progress.Style=ProgressBarStyle.Marquee; log.Clear();
      string extra="";
      // Preserve a root directory (C:\) while avoiding a trailing escape before a quote.
      if(selectedFolder.Length>0) extra=" -ScanPath \""+selectedFolder.TrimEnd('\\')+"\\.\"";
      var info=new ProcessStartInfo("powershell.exe","-NoProfile -NonInteractive -ExecutionPolicy Bypass -File \""+script+"\" -OutputPath \""+ReportDir+"\""+extra);
      info.UseShellExecute=false; info.CreateNoWindow=true; info.RedirectStandardOutput=true; info.RedirectStandardError=true;
      var current=new Process { StartInfo=info,EnableRaisingEvents=true };
      worker=current;
      current.OutputDataReceived += delegate(object s,DataReceivedEventArgs e){if(e.Data!=null)Append(e.Data);};
      current.ErrorDataReceived += delegate(object s,DataReceivedEventArgs e){if(e.Data!=null)Append("Collector: "+e.Data);};
      current.Exited += delegate {
        current.WaitForExit(); // Drain redirected output before posting completion to the UI.
        int code=current.ExitCode;
        BeginInvoke((Action)delegate {
          current.Dispose(); worker=null; progress.Style=ProgressBarStyle.Blocks; progress.Value=code==0?100:0;
          state.Text=code==0?"Scan finished. Open reports and review findings plus coverage.":"Scan failed. Review the collector output.";
          consent.Enabled=true; scan.Enabled=consent.Checked;
        });
      };
      try { current.Start();current.BeginOutputReadLine();current.BeginErrorReadLine(); }
      catch(Exception e){current.Dispose();worker=null;scan.Enabled=consent.Checked;consent.Enabled=true;progress.Style=ProgressBarStyle.Blocks;MessageBox.Show(e.Message);}
    }
    [STAThread] public static void Main(){Application.EnableVisualStyles();Application.Run(new TraceWindow());}
  }
}
