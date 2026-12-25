using System;
using System.IO;
using System.IO.Compression;
using System.Reflection;
using System.Security.Cryptography;
using System.Diagnostics;
using System.Drawing;
using System.Windows.Forms;
using System.Threading.Tasks;
[assembly: AssemblyTitle("aureon.defender Setup")]
[assembly: AssemblyVersion("0.7.0.0")]
[assembly: AssemblyFileVersion("0.7.0.0")]
internal static class Setup {
    // Filled by the build from the exact published ZIP.
    const string PayloadDigest="__PAYLOAD_SHA256__";
    static string Extract(string target) {
        Directory.CreateDirectory(target);
        string root=Path.GetFullPath(target).TrimEnd(Path.DirectorySeparatorChar)+Path.DirectorySeparatorChar;
        using(var stream=Assembly.GetExecutingAssembly().GetManifestResourceStream("Payload")) {
            using(var hash=SHA256.Create()) {
                string actual=BitConverter.ToString(hash.ComputeHash(stream)).Replace("-", "").ToLowerInvariant();
                if(actual!=PayloadDigest)throw new InvalidDataException("The installer payload did not match its integrity check.");
            }
        }
        using(var stream=Assembly.GetExecutingAssembly().GetManifestResourceStream("Payload"))
        using(var zip=new ZipArchive(stream,ZipArchiveMode.Read)) {
            long total=0;
            foreach(var entry in zip.Entries) {
                total+=entry.Length;if(total>600L*1024*1024)throw new InvalidDataException("Unexpected payload size.");
                string dest=Path.GetFullPath(Path.Combine(root,entry.FullName.Replace('/',Path.DirectorySeparatorChar)));
                if(!dest.StartsWith(root,StringComparison.OrdinalIgnoreCase))throw new InvalidDataException("Invalid archive path.");
                if(entry.FullName.EndsWith("/")||entry.FullName.EndsWith("\\")){Directory.CreateDirectory(dest);continue;}
                Directory.CreateDirectory(Path.GetDirectoryName(dest));
                using(var source=entry.Open())using(var output=new FileStream(dest,FileMode.CreateNew,FileAccess.Write))source.CopyTo(output);
            }
        }
        string exe=Path.Combine(root,"aureon.defender","aureon.defender.exe");
        if(!File.Exists(exe))throw new InvalidDataException("Application missing from payload.");
        return exe;
    }
    // Nocturne: the app's palette (ink, ivory, amber) over the pond wallpaper the app itself uses.
    static readonly Color Ink=Color.FromArgb(11,10,9), Head=Color.FromArgb(244,234,221), Text=Color.FromArgb(233,224,212), Ivory=Color.FromArgb(227,205,180), Amber=Color.FromArgb(235,194,143);
    static Font SerifFont(float size) {
        foreach(var name in new[]{"Georgia","Cambria","Times New Roman"}) {
            try{var f=new Font(name,size,FontStyle.Regular);if(f.Name==name)return f;f.Dispose();}catch{}
        }
        return new Font(FontFamily.GenericSerif,size);
    }
    sealed class NocturneForm:Form {
        Image pond;
        public NocturneForm() {
            DoubleBuffered=true;
            try{var s=Assembly.GetExecutingAssembly().GetManifestResourceStream("Pond");if(s!=null)pond=Image.FromStream(s);}catch{pond=null;}
        }
        protected override void OnHandleCreated(EventArgs e) {
            base.OnHandleCreated(e);
            try { // dark title bar on Windows 10 20H1+, title bar colour on Windows 11; older systems ignore both
                int on=1;DwmSetWindowAttribute(Handle,20,ref on,4);
                int caption=Ink.R|(Ink.G<<8)|(Ink.B<<16);DwmSetWindowAttribute(Handle,35,ref caption,4);
                int text=Head.R|(Head.G<<8)|(Head.B<<16);DwmSetWindowAttribute(Handle,36,ref text,4);
            } catch {}
        }
        protected override void OnPaintBackground(PaintEventArgs e) {
            var g=e.Graphics;var r=ClientRectangle;g.Clear(Ink);
            if(pond!=null) { // cover the window, weighted to the lotus in the lower middle of the picture
                float scale=Math.Max((float)r.Width/pond.Width,(float)r.Height/pond.Height)*1.15f;
                float w=pond.Width*scale,h=pond.Height*scale;
                g.InterpolationMode=System.Drawing.Drawing2D.InterpolationMode.HighQualityBicubic;
                g.DrawImage(pond,(r.Width-w)/2f,r.Height-h*0.92f,w,h);
            }
            using(var shade=new System.Drawing.Drawing2D.LinearGradientBrush(r,Color.FromArgb(150,Ink),Color.FromArgb(235,Ink),0f))g.FillRectangle(shade,r);
            using(var top=new System.Drawing.Drawing2D.LinearGradientBrush(r,Color.FromArgb(120,Ink),Color.FromArgb(10,Ink),90f))g.FillRectangle(top,r);
        }
        protected override void Dispose(bool disposing){if(disposing&&pond!=null)pond.Dispose();base.Dispose(disposing);}
    }
    sealed class NocturneProgress:Control {
        readonly Timer timer=new Timer{Interval=16};int pos;bool running=true;
        public NocturneProgress(){SetStyle(ControlStyles.AllPaintingInWmPaint|ControlStyles.OptimizedDoubleBuffer|ControlStyles.UserPaint|ControlStyles.SupportsTransparentBackColor,true);BackColor=Color.Transparent;timer.Tick+=(s,e)=>{pos=(pos+4)%(Width+Width/3);Invalidate();};timer.Start();}
        public void Stop(){running=false;timer.Stop();Invalidate();}
        protected override void OnPaint(PaintEventArgs e) {
            var g=e.Graphics;
            using(var track=new SolidBrush(Color.FromArgb(40,Ivory)))g.FillRectangle(track,0,0,Width,Height);
            if(!running)return;
            int seg=Width/3,x=pos-seg;
            using(var fill=new SolidBrush(Ivory))g.FillRectangle(fill,Math.Max(0,x),0,Math.Min(seg,Math.Min(Width-x,x+seg)),Height);
        }
        protected override void Dispose(bool disposing){if(disposing)timer.Dispose();base.Dispose(disposing);}
    }
    [System.Runtime.InteropServices.DllImport("dwmapi.dll")] static extern int DwmSetWindowAttribute(IntPtr hwnd,int attribute,ref int value,int size);
    [STAThread] static int Main(string[] args) {
        if(args.Length==1&&args[0].StartsWith("/verify=",StringComparison.OrdinalIgnoreCase)) {
            string target=Path.GetFullPath(args[0].Substring(8));
            try {string exe=Extract(target);File.WriteAllText(Path.Combine(target,"verification.json"),"{\"payload_verified\":true,\"application_present\":true,\"installation_performed\":false}");return 0;}
            catch(Exception ex){File.WriteAllText(Path.Combine(target,"verification-error.txt"),ex.Message);return 1;}
        }
        Application.EnableVisualStyles();Application.SetCompatibleTextRenderingDefault(false);
        var form=new NocturneForm {Text="aureon.defender Setup",ClientSize=new Size(520,280),StartPosition=FormStartPosition.CenterScreen,FormBorderStyle=FormBorderStyle.FixedDialog,MaximizeBox=false,MinimizeBox=true,BackColor=Ink,ForeColor=Text};
        try{form.Icon=Icon.ExtractAssociatedIcon(Application.ExecutablePath);}catch{}
        var heading=new Label {Text="aureon.defender",Font=SerifFont(26f),ForeColor=Head,BackColor=Color.Transparent,Location=new Point(34,30),AutoSize=true};
        var status=new Label {Text="Preparing your installation\u2026",ForeColor=Text,BackColor=Color.Transparent,Location=new Point(36,104),Size=new Size(448,56),Font=new Font("Segoe UI",11f)};
        var progress=new NocturneProgress {Location=new Point(36,186),Size=new Size(448,4)};
        var note=new Label {Text="Windows will ask you to approve the machine installation.",ForeColor=Amber,BackColor=Color.Transparent,Location=new Point(36,210),Size=new Size(448,40),Font=new Font("Segoe UI",9.5f)};
        form.Controls.AddRange(new Control[]{heading,status,progress,note});
        bool working=true;int result=1;form.FormClosing+=(s,e)=>{if(working)e.Cancel=true;};
        form.Shown+=async(s,e)=> {
            try {
                string stage=Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),"Aureon","Installers",Guid.NewGuid().ToString("N"));
                string exe=await Task.Run(()=>Extract(stage));
                status.Text="Starting installation. Approve the Windows administrator prompt to continue.";
                var start=new ProcessStartInfo(exe,"install") {UseShellExecute=true,WorkingDirectory=Path.GetDirectoryName(exe)};
                using(var child=Process.Start(start)){await Task.Run(()=>child.WaitForExit());if(child.ExitCode!=0)throw new Exception("The application installer did not finish. No success is claimed. See the Aureon log or try the portable ZIP.");}
                result=0;working=false;form.Close();
            } catch(Exception ex){working=false;progress.Stop();status.Text="Installation did not complete.";note.Text="Your download remains available to retry.";MessageBox.Show(form,ex.Message,"aureon.defender Setup",MessageBoxButtons.OK,MessageBoxIcon.Information);form.Close();}
        };
        Application.Run(form);return result;
    }
}
