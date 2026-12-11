using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Net;
using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Runtime.InteropServices;
using System.Web.Script.Serialization;
using System.Windows.Forms;

[assembly: DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
[assembly: System.Reflection.AssemblyVersion("0.5.0.0")]
[assembly: System.Reflection.AssemblyFileVersion("0.5.0.0")]

namespace Cs2Esp
{
    static class Native
    {
        [StructLayout(LayoutKind.Sequential)] public struct Rect { public int Left, Top, Right, Bottom; }
        [StructLayout(LayoutKind.Sequential)] public struct Point { public int X, Y; }
        [DllImport("kernel32.dll", SetLastError=true)] public static extern IntPtr OpenProcess(uint access, bool inherit, int id);
        [DllImport("kernel32.dll", SetLastError=true)] public static extern bool ReadProcessMemory(IntPtr process, IntPtr address, [Out] byte[] buffer, UIntPtr size, out UIntPtr read);
        [DllImport("kernel32.dll")] public static extern bool CloseHandle(IntPtr handle);
        [DllImport("user32.dll")] public static extern bool GetClientRect(IntPtr window, out Rect rect);
        [DllImport("user32.dll")] public static extern bool ClientToScreen(IntPtr window, ref Point point);
        [DllImport("user32.dll")] public static extern IntPtr GetForegroundWindow();
        [DllImport("user32.dll")] public static extern short GetAsyncKeyState(int key);
        [DllImport("user32.dll")] public static extern bool SetProcessDPIAware();
        [DllImport("user32.dll")] public static extern bool SetWindowPos(IntPtr window, IntPtr after, int x, int y, int width, int height, uint flags);
        [DllImport("winmm.dll")] public static extern uint timeBeginPeriod(uint period);
        [DllImport("winmm.dll")] public static extern uint timeEndPeriod(uint period);
    }

    sealed class TimerResolution : IDisposable
    {
        readonly bool active = Native.timeBeginPeriod(1) == 0;
        public void Dispose() { if (active) Native.timeEndPeriod(1); }
    }

    sealed class Memory : IDisposable
    {
        IntPtr handle;
        public Memory(int id)
        {
            // PROCESS_VM_READ | PROCESS_QUERY_LIMITED_INFORMATION. No writes or injection.
            handle = Native.OpenProcess(0x10 | 0x1000, false, id);
            if (handle == IntPtr.Zero) throw new Win32Exception(Marshal.GetLastWin32Error(), "Cannot open the CS2 process for reading.");
        }
        public bool Bytes(long address, int count, out byte[] bytes)
        {
            bytes = new byte[0];
            const long maximumAddress = 0x0000800000000000;
            if (count < 1 || count > 4096 || address < 0x10000 || address >= maximumAddress
                || address > maximumAddress-count || handle == IntPtr.Zero) return false;
            bytes = new byte[count];
            UIntPtr read;
            return Native.ReadProcessMemory(handle, new IntPtr(address), bytes, new UIntPtr((uint)count), out read) && read.ToUInt64() == (ulong)count;
        }
        public bool Pointer(long address, out long value)
        {
            byte[] data; value = 0;
            if (!Bytes(address, 8, out data)) return false;
            value = BitConverter.ToInt64(data, 0);
            return value >= 0x10000 && value < 0x0000800000000000;
        }
        public bool Int(long address, out int value)
        {
            byte[] data; value = 0;
            if (!Bytes(address, 4, out data)) return false;
            value = BitConverter.ToInt32(data, 0); return true;
        }
        public bool Byte(long address, out byte value)
        {
            byte[] data; value = 0;
            if (!Bytes(address, 1, out data)) return false;
            value = data[0]; return true;
        }
        public void Dispose() { if (handle != IntPtr.Zero) { Native.CloseHandle(handle); handle = IntPtr.Zero; } }
    }

    sealed class Offsets
    {
        public int EntityList, LocalPawn, LocalController, ViewMatrix, Health, Team, PawnHandle, SceneNode, Origin, PlayerOrigin;
        public int EntityStride = 0x70;
        static Dictionary<string, object> Map(object obj)
        {
            var map = obj as Dictionary<string, object>;
            if (map == null) throw new InvalidDataException("Invalid JSON schema: expected an object.");
            return map;
        }
        static int Value(Dictionary<string, object> map, string name)
        {
            object raw;
            if (!map.TryGetValue(name,out raw) || !(raw is int || raw is long))
                throw new InvalidDataException("Invalid integer offset: " + name);
            long value = Convert.ToInt64(raw);
            if (value <= 0 || value > 0x40000000) throw new InvalidDataException("Invalid offset: " + name);
            return (int)value;
        }
        static int Field(Dictionary<string, object> classes, string cls, string name)
        {
            return Value(Map(Map(classes[cls])["fields"]), name);
        }
        public static Offsets Parse(string globals, string schema)
        {
            SafeData.CheckJsonText(globals); SafeData.CheckJsonText(schema);
            try
            {
            var json = new JavaScriptSerializer { MaxJsonLength = SafeData.MaxJsonBytes, RecursionLimit = 32 };
            var g = Map(Map(json.DeserializeObject(globals))["client.dll"]);
            var c = Map(Map(Map(json.DeserializeObject(schema))["client.dll"])["classes"]);
            return new Offsets {
                EntityList = Value(g, "dwEntityList"), LocalPawn = Value(g, "dwLocalPlayerPawn"), LocalController = Value(g, "dwLocalPlayerController"), ViewMatrix = Value(g, "dwViewMatrix"),
                Health = Field(c, "C_BaseEntity", "m_iHealth"), Team = Field(c, "C_BaseEntity", "m_iTeamNum"),
                PawnHandle = Field(c, "CCSPlayerController", "m_hPlayerPawn"),
                SceneNode = Field(c, "C_BaseEntity", "m_pGameSceneNode"), Origin = Field(c, "CGameSceneNode", "m_vecAbsOrigin"),
                PlayerOrigin = Field(c, "C_BasePlayerPawn", "m_vOldOrigin")
            };
            }
            catch (Exception error)
            {
                if (error is InvalidDataException) throw;
                if (error is ArgumentException || error is InvalidOperationException || error is KeyNotFoundException
                    || error is InvalidCastException || error is FormatException || error is OverflowException)
                    throw new InvalidDataException("Malformed JSON or incompatible offset schema.",error);
                throw;
            }
        }
        public static Offsets Load()
        {
            return LoadFromDirectory(AppDomain.CurrentDomain.BaseDirectory);
        }
        internal static Offsets LoadFromDirectory(string dir)
        {
            string globalsPath = Path.Combine(dir, "offsets.json"), schemaPath = Path.Combine(dir, "client_dll.json");
            Offsets result;
            bool hasGlobals = File.Exists(globalsPath), hasSchema = File.Exists(schemaPath);
            if (hasGlobals != hasSchema) throw new InvalidDataException("Provide both pinned JSON files, or remove both to download the pinned pair.");
            if (hasGlobals)
            {
                Console.WriteLine("Using local offsets.json and client_dll.json.");
                result = Parse(SafeData.VerifyJson(SafeData.ReadFile(globalsPath,SafeData.MaxJsonBytes),"offsets.json"),
                    SafeData.VerifyJson(SafeData.ReadFile(schemaPath,SafeData.MaxJsonBytes),"client_dll.json"));
            }
            else
            {
                Console.WriteLine("Downloading pinned offset data from a2x/cs2-dumper (GitHub)...");
                var web = new DataClient();
                result = Parse(web.DownloadPinned("offsets.json"),web.DownloadPinned("client_dll.json"));
            }
            result.EntityStride = SafeData.ReadStride(Path.Combine(dir,"entity-stride.txt"));
            return result;
        }
    }

    static class SafeData
    {
        public const int MaxJsonBytes = 1024*1024;
        public const string Revision = "ee352df41e110a0b7f9c5c898c60d65ff1f7a76b";
        public const string Root = "https://raw.githubusercontent.com/a2x/cs2-dumper/" + Revision + "/output/";
        static readonly UTF8Encoding StrictUtf8 = new UTF8Encoding(false,true);
        public static string ExpectedHash(string name)
        {
            if (name == "offsets.json") return "f93208b2d0fa9822571ba1198fb589f5f693c93918f4d08b1ece06a8bdfc1775";
            if (name == "client_dll.json") return "3f85886ef3809ac841cb7880bd997c9182e6d38e94b085a95ed190037f0f525f";
            throw new InvalidDataException("Unexpected data filename.");
        }
        public static string Hash(byte[] bytes)
        {
            using (var sha=SHA256.Create()) return BitConverter.ToString(sha.ComputeHash(bytes)).Replace("-","").ToLowerInvariant();
        }
        public static byte[] ReadBounded(Stream input, int limit, Action checkpoint)
        {
            if (limit < 1 || limit > MaxJsonBytes) throw new ArgumentOutOfRangeException("limit");
            using (var output = new MemoryStream())
            {
                byte[] buffer = new byte[8192];
                for (;;)
                {
                    if (checkpoint != null) checkpoint();
                    int count = input.Read(buffer,0,Math.Min(buffer.Length,limit-(int)output.Length+1));
                    if (checkpoint != null) checkpoint();
                    if (count == 0) return output.ToArray();
                    if (output.Length+count > limit) throw new InvalidDataException("Data exceeds the permitted byte limit.");
                    output.Write(buffer,0,count);
                }
            }
        }
        public static byte[] ReadFile(string path,int limit)
        {
            using (var file = new FileStream(path,FileMode.Open,FileAccess.Read,FileShare.Read))
            {
                if (file.Length > limit) throw new InvalidDataException("File exceeds the permitted byte limit: " + Path.GetFileName(path));
                return ReadBounded(file,limit,null);
            }
        }
        public static void CheckJsonText(string text)
        {
            if (text == null || text.Length == 0 || text.Length > MaxJsonBytes || StrictUtf8.GetByteCount(text) > MaxJsonBytes)
                throw new InvalidDataException("JSON must contain between 1 and 1048576 UTF-8 bytes.");
        }
        public static string Decode(byte[] bytes)
        {
            if (bytes == null || bytes.Length == 0 || bytes.Length > MaxJsonBytes) throw new InvalidDataException("Invalid JSON byte length.");
            try
            {
                int start = bytes.Length >= 3 && bytes[0]==0xef && bytes[1]==0xbb && bytes[2]==0xbf ? 3 : 0;
                string text=StrictUtf8.GetString(bytes,start,bytes.Length-start); CheckJsonText(text); return text;
            }
            catch (DecoderFallbackException error) { throw new InvalidDataException("JSON is not valid UTF-8.",error); }
        }
        public static string VerifyJson(byte[] bytes,string name)
        {
            if (bytes == null || bytes.Length == 0 || bytes.Length > MaxJsonBytes) throw new InvalidDataException("Invalid JSON byte length.");
            if (!string.Equals(Hash(bytes),ExpectedHash(name),StringComparison.Ordinal))
                throw new InvalidDataException("SHA-256 mismatch for " + name + "; only the pinned data pair is accepted.");
            return Decode(bytes);
        }
        public static int ReadStride(string path)
        {
            if (!File.Exists(path)) return 112;
            try
            {
                byte[] data = ReadFile(path,64);
                int value;
                if (int.TryParse(StrictUtf8.GetString(data).Trim().TrimStart('\ufeff'),
                    System.Globalization.NumberStyles.None,System.Globalization.CultureInfo.InvariantCulture,out value)
                    && (value == 112 || value == 120)) return value;
            }
            catch (Exception error)
            {
                if (!(error is IOException || error is InvalidDataException || error is UnauthorizedAccessException || error is DecoderFallbackException)) throw;
            }
            Console.Error.WriteLine("Invalid entity-stride.txt; using default 112."); return 112;
        }
    }

    sealed class DataClient
    {
        internal static bool ValidCertificate(object sender,X509Certificate certificate,X509Chain chain,SslPolicyErrors errors)
        {
            return certificate != null && errors == SslPolicyErrors.None;
        }
        internal static HttpWebRequest CreatePinnedRequest(string name)
        {
            SafeData.ExpectedHash(name); // Reject traversal, alternative hosts and unknown filenames.
            ServicePointManager.SecurityProtocol = SecurityProtocolType.Tls12;
            ServicePointManager.CheckCertificateRevocationList=true;
            var request = (HttpWebRequest)WebRequest.Create(new Uri(SafeData.Root+name));
            request.Method="GET"; request.Timeout=15000; request.ReadWriteTimeout=15000;
            request.AllowAutoRedirect=false; request.AutomaticDecompression=DecompressionMethods.None;
            request.ServerCertificateValidationCallback=ValidCertificate;
            request.UseDefaultCredentials=false; request.Credentials=null; request.PreAuthenticate=false;
            request.UserAgent="CS2-ESP/0.5"; request.Accept="application/json";
            return request;
        }
        public string DownloadPinned(string name)
        {
            return SafeData.VerifyJson(Receive(CreatePinnedRequest(name),SafeData.MaxJsonBytes,15000),name);
        }
        internal static byte[] Receive(HttpWebRequest request,int limit,int deadlineMs)
        {
            if (deadlineMs < 1 || deadlineMs > 15000) throw new ArgumentOutOfRangeException("deadlineMs");
            request.Timeout=Math.Min(request.Timeout,deadlineMs);
            request.ReadWriteTimeout=Math.Min(request.ReadWriteTimeout,deadlineMs);
            using (var deadline = new System.Threading.CancellationTokenSource(deadlineMs))
            using (deadline.Token.Register(request.Abort))
            {
                try
                {
                    using (var response = (HttpWebResponse)request.GetResponse())
                    {
                        if (response.StatusCode != HttpStatusCode.OK || response.ResponseUri != request.RequestUri)
                            throw new InvalidDataException("Unexpected HTTP status or redirect.");
                        if (response.ContentLength > limit) throw new InvalidDataException("HTTP file exceeds the byte limit.");
                        string encoding=response.Headers[HttpResponseHeader.ContentEncoding];
                        if (!string.IsNullOrEmpty(encoding) && !string.Equals(encoding,"identity",StringComparison.OrdinalIgnoreCase))
                            throw new InvalidDataException("Compressed HTTP data is not accepted.");
                        using (Stream input = response.GetResponseStream())
                            return SafeData.ReadBounded(input,limit,delegate { deadline.Token.ThrowIfCancellationRequested(); });
                    }
                }
                catch (Exception error)
                {
                    var webError=error as WebException;
                    if (webError!=null && webError.Response!=null) webError.Response.Close();
                    request.Abort();
                    if (deadline.IsCancellationRequested || (error is WebException && ((WebException)error).Status==WebExceptionStatus.Timeout))
                        throw new TimeoutException("Data download exceeded its deadline.",error);
                    throw;
                }
            }
        }
    }

    static class Projection
    {
        public static bool Finite(float v) { return !float.IsNaN(v) && !float.IsInfinity(v); }
        public static bool Screen(float[] m, float x, float y, float z, int width, int height, out PointF point)
        {
            point = PointF.Empty;
            float w = m[12]*x + m[13]*y + m[14]*z + m[15];
            if (!Finite(w) || w < 0.01f) return false;
            float sx = (m[0]*x + m[1]*y + m[2]*z + m[3])/w;
            float sy = (m[4]*x + m[5]*y + m[6]*z + m[7])/w;
            if (!Finite(sx) || !Finite(sy)) return false;
            point = new PointF((sx+1)*width/2f, (1-sy)*height/2f);
            return Finite(point.X) && Finite(point.Y);
        }
        struct Clip { public float X, Y, W; }
        static Clip Transform(float[] m, float x, float y, float z)
        {
            return new Clip { X = m[0]*x + m[1]*y + m[2]*z + m[3],
                Y = m[4]*x + m[5]*y + m[6]*z + m[7], W = m[12]*x + m[13]*y + m[14]*z + m[15] };
        }
        public static bool Bounds(float[] m, float x, float y, float z, int width, int height, out RectangleF bounds)
        {
            bounds = RectangleF.Empty;
            if (!Finite(x) || !Finite(y) || !Finite(z) || width <= 0 || height <= 0) return false;
            const float near = 0.01f;
            var corners = new Clip[8]; var visible = new List<Clip>();
            for (int i = 0; i < 8; i++)
            {
                Clip p = Transform(m, x + ((i & 1) == 0 ? -16 : 16), y + ((i & 2) == 0 ? -16 : 16), z + ((i & 4) == 0 ? 0 : 72));
                if (!Finite(p.X) || !Finite(p.Y) || !Finite(p.W)) return false;
                corners[i] = p;
                if (p.W >= near) visible.Add(p);
            }
            // Clip each of the 12 edges instead of discarding a partially visible player.
            for (int i = 0; i < 8; i++)
                for (int bit = 1; bit <= 4; bit <<= 1)
                {
                    int j = i ^ bit;
                    if (j <= i) continue;
                    Clip a = corners[i], b = corners[j];
                    if ((a.W >= near) == (b.W >= near)) continue;
                    float t = (near-a.W)/(b.W-a.W);
                    visible.Add(new Clip { X = a.X+(b.X-a.X)*t, Y = a.Y+(b.Y-a.Y)*t, W = near });
                }
            if (visible.Count == 0) return false;
            float left = float.PositiveInfinity, top = float.PositiveInfinity, right = float.NegativeInfinity, bottom = float.NegativeInfinity;
            foreach (Clip p in visible)
            {
                float sx = (p.X/p.W+1)*width/2f, sy = (1-p.Y/p.W)*height/2f;
                if (!Finite(sx) || !Finite(sy)) return false;
                left = Math.Min(left,sx); right = Math.Max(right,sx);
                top = Math.Min(top,sy); bottom = Math.Max(bottom,sy);
            }
            // Clip the drawing rectangle to the viewport to keep GDI coordinates bounded.
            left = Math.Max(0,left); top = Math.Max(0,top);
            right = Math.Min(width-1,right); bottom = Math.Min(height-1,bottom);
            if (right-left < 1 || bottom-top < 1) return false;
            bounds = RectangleF.FromLTRB(left,top,right,bottom); return true;
        }
    }

    sealed class Box
    {
        public RectangleF Bounds;
        public int Health;
        public bool Teammate;
    }

    sealed class MotionFilter
    {
        sealed class Sample { public float X, Y, Z; public double Time; public int Handle; }
        readonly Dictionary<long,Sample> samples = new Dictionary<long,Sample>();
        public void Clear() { samples.Clear(); }
        public void KeepOnly(HashSet<long> live)
        {
            var removed = new List<long>();
            foreach (long key in samples.Keys) if (!live.Contains(key)) removed.Add(key);
            foreach (long key in removed) samples.Remove(key);
        }
        public void Update(long key, int handle, double now, ref float x, ref float y, ref float z)
        {
            Sample previous;
            if (!samples.TryGetValue(key,out previous))
            {
                samples[key] = new Sample { X=x, Y=y, Z=z, Time=now, Handle=handle }; return;
            }
            double elapsed = now-previous.Time;
            float dx=x-previous.X, dy=y-previous.Y, dz=z-previous.Z;
            // Reset on respawn, teleport, long sampling gaps, and clock discontinuities.
            if (previous.Handle == handle && elapsed > 0 && elapsed < 0.15 && dx*dx+dy*dy+dz*dz < 64*64)
            {
                float alpha = (float)(1-Math.Exp(-elapsed/0.018));
                x = previous.X+dx*alpha; y = previous.Y+dy*alpha; z = previous.Z+dz*alpha;
            }
            previous.X=x; previous.Y=y; previous.Z=z; previous.Time=now; previous.Handle=handle;
        }
    }

    sealed class Overlay : Form
    {
        readonly Process game;
        readonly Memory memory;
        readonly Offsets offsets;
        readonly long client;
        readonly Timer timer = new Timer();
        readonly List<Box> boxes = new List<Box>();
        readonly MotionFilter motion = new MotionFilter();
        readonly Stopwatch frameClock = Stopwatch.StartNew();
        IntPtr cachedWindow;
        double lastWindowRefresh = -1;
        int framesSinceLog;
        double lastFrameLog;
        bool enabled = true, previousF8;
        string status = "Waiting for a match";
        string diagnostics = "";
        DateTime lastLog = DateTime.MinValue;
        internal Box[] CaptureFrame(int width, int height)
        {
            boxes.Clear(); ReadFrame(width,height); return boxes.ToArray();
        }

        public Overlay(Process process, Memory reader, Offsets data, long module)
        {
            game = process; memory = reader; offsets = data; client = module;
            FormBorderStyle = FormBorderStyle.None;
            ShowInTaskbar = false; TopMost = true;
            BackColor = Color.Magenta; TransparencyKey = Color.Magenta;
            DoubleBuffered = true; StartPosition = FormStartPosition.Manual;
            timer.Interval = 8; timer.Tick += Tick; timer.Start();
        }
        protected override bool ShowWithoutActivation { get { return true; } }
        protected override CreateParams CreateParams
        {
            get { var p = base.CreateParams; p.ExStyle |= 0x80000 | 0x20 | 0x80 | 0x8000000; return p; }
        }
        bool Entity(long list, int index, out long entity)
        {
            entity = 0; long chunk;
            if (index < 0 || index >= 0x7fff) return false;
            return memory.Pointer(list + 0x10 + 8L * (index >> 9), out chunk)
                && memory.Pointer(chunk + (long)offsets.EntityStride * (index & 0x1ff), out entity);
        }
        void Tick(object sender, EventArgs args)
        {
            if ((Native.GetAsyncKeyState(0x23) & 0x8000) != 0) { Close(); return; }
            bool f8 = (Native.GetAsyncKeyState(0x77) & 0x8000) != 0;
            if (f8 && !previousF8) enabled = !enabled;
            previousF8 = f8;
            try
            {
                if (game.HasExited) { Close(); return; }
                double now = frameClock.Elapsed.TotalSeconds;
                if (cachedWindow == IntPtr.Zero || now-lastWindowRefresh >= 1)
                {
                    game.Refresh(); cachedWindow = game.MainWindowHandle; lastWindowRefresh = now;
                }
                IntPtr window = cachedWindow;
                boxes.Clear();
                if (window == IntPtr.Zero || Native.GetForegroundWindow() != window) { motion.Clear(); Hide(); return; }
                Native.Rect rect; var origin = new Native.Point();
                if (!Native.GetClientRect(window, out rect) || !Native.ClientToScreen(window, ref origin)) { Hide(); return; }
                int width = rect.Right - rect.Left, height = rect.Bottom - rect.Top;
                if (width <= 0 || height <= 0) { Hide(); return; }
                // Reposition only when geometry changes, rather than reconfiguring the layered window every frame.
                if (Left != origin.X || Top != origin.Y || Width != width || Height != height)
                    Native.SetWindowPos(Handle, new IntPtr(-1), origin.X, origin.Y, width, height, 0x10);
                if (!Visible) Show();
                if (enabled) ReadFrame(width, height); else { motion.Clear(); status = "Paused"; diagnostics = ""; }
                Invalidate(); Update(); framesSinceLog++;
                if ((DateTime.UtcNow - lastLog).TotalSeconds >= 5)
                {
                    double seconds = now-lastFrameLog;
                    Console.WriteLine("{0:HH:mm:ss} {1}; boxes: {2}; fps={3:F0}; {4}", DateTime.Now, status, boxes.Count,
                        seconds > 0 ? framesSinceLog/seconds : 0, diagnostics);
                    lastLog = DateTime.UtcNow;
                    framesSinceLog=0; lastFrameLog=now;
                }
            }
            catch (InvalidOperationException) { Close(); }
            catch (Win32Exception error) { status = error.Message; boxes.Clear(); Invalidate(); }
        }
        void ReadFrame(int width, int height)
        {
            diagnostics = "";
            long list, local = 0, controllerLocal; byte localTeam = 0;
            if (!memory.Pointer(client + offsets.EntityList, out list)) { motion.Clear(); status = "Cannot read entity list"; return; }
            memory.Pointer(client + offsets.LocalPawn, out local);
            if (local != 0) memory.Byte(local + offsets.Team, out localTeam);
            // A spectator or a player changing teams may temporarily have no pawn.
            if (localTeam != 2 && localTeam != 3 && memory.Pointer(client + offsets.LocalController, out controllerLocal))
                memory.Byte(controllerLocal + offsets.Team, out localTeam);
            byte[] matrixBytes;
            if (!memory.Bytes(client + offsets.ViewMatrix, 64, out matrixBytes)) { motion.Clear(); status = "Cannot read view matrix"; return; }
            float[] matrix = new float[16]; Buffer.BlockCopy(matrixBytes, 0, matrix, 0, 64);
            double now = frameClock.Elapsed.TotalSeconds;
            var live = new HashSet<long>();
            int controllers = 0, pawns = 0, validPlayers = 0, badPosition = 0, outside = 0, originFallbacks = 0;
            for (int i = 1; i <= 64; i++)
            {
                long controller, pawn, node; int handle, health; byte team;
                if (!Entity(list, i, out controller)) continue;
                controllers++;
                if (!memory.Int(controller + offsets.PawnHandle, out handle)
                    || handle == -1 || !Entity(list, handle & 0x7fff, out pawn) || pawn == local) continue;
                pawns++;
                if (!memory.Int(pawn + offsets.Health, out health) || health <= 0
                    || !memory.Byte(pawn + offsets.Team, out team) || (team != 2 && team != 3)) continue;
                validPlayers++;
                float x, y, z;
                if (!Position(pawn + offsets.PlayerOrigin, out x, out y, out z))
                {
                    if (!memory.Pointer(pawn + offsets.SceneNode, out node) || !Position(node + offsets.Origin, out x, out y, out z))
                    { badPosition++; continue; }
                    originFallbacks++;
                }
                live.Add(pawn);
                motion.Update(pawn,handle,now,ref x,ref y,ref z);
                RectangleF bounds;
                if (!Projection.Bounds(matrix, x, y, z, width, height, out bounds)) { outside++; continue; }
                boxes.Add(new Box { Bounds = bounds, Health = health, Teammate = team == localTeam });
            }
            motion.KeepOnly(live);
            status = validPlayers == 0 ? "No other live players / check offsets" : "Active";
            diagnostics = string.Format("controllers={0} pawns={1} alive={2} badPosition={3} clipped={4} fallback={5}",
                controllers, pawns, validPlayers, badPosition, outside, originFallbacks);
        }
        bool Position(long address, out float x, out float y, out float z)
        {
            x = y = z = 0; byte[] xyz;
            if (!memory.Bytes(address,12,out xyz)) return false;
            x = BitConverter.ToSingle(xyz,0); y = BitConverter.ToSingle(xyz,4); z = BitConverter.ToSingle(xyz,8);
            return Projection.Finite(x) && Projection.Finite(y) && Projection.Finite(z)
                && Math.Abs(x) < 1000000 && Math.Abs(y) < 1000000 && Math.Abs(z) < 1000000;
        }
        protected override void OnPaint(PaintEventArgs e)
        {
            base.OnPaint(e);
            using (var dark = new Pen(Color.Black, 4))
            using (var bright = new Pen(Color.LimeGreen, 2))
            using (var ally = new Pen(Color.DeepSkyBlue, 2))
            {
                foreach (var box in boxes)
                {
                    RectangleF b = box.Bounds;
                    e.Graphics.DrawRectangle(dark, b.X, b.Y, b.Width, b.Height);
                    e.Graphics.DrawRectangle(box.Teammate ? ally : bright, b.X, b.Y, b.Width, b.Height);
                    float textY = Math.Max(0,b.Y-16);
                    e.Graphics.DrawString(box.Health + " HP", Font, Brushes.Black, b.X+1, textY+1);
                    e.Graphics.DrawString(box.Health + " HP", Font, Brushes.White, b.X, textY);
                }
            }
            e.Graphics.DrawString("CS2 ESP v0.5 | ALL players | F8: toggle | End: exit | " + status, Font, Brushes.White, 12, 12);
        }
        protected override void Dispose(bool disposing)
        {
            if (disposing) timer.Dispose();
            base.Dispose(disposing);
        }
    }

    static class Program
    {
        static void Check(bool condition, string message) { if (!condition) throw new Exception("Self-test failed: " + message); }
        static void SelfTest()
        {
            float[] m = { 1,0,0,0, 0,1,0,0, 0,0,1,0, 0,0,0,1 }; PointF p;
            Check(Projection.Screen(m, 0,0,0,1920,1080,out p) && p.X == 960 && p.Y == 540, "center projection");
            Check(Projection.Screen(m, 1,1,0,1920,1080,out p) && p.X == 1920 && p.Y == 0, "axis orientation");
            m[15] = -1; Check(!Projection.Screen(m,0,0,0,1920,1080,out p), "behind camera rejected");
            m[15] = 0; Check(!Projection.Screen(m,0,0,0,1920,1080,out p), "near-plane rejected");
            m[15] = 1; Check(!Projection.Screen(m,float.NaN,0,0,1920,1080,out p), "NaN rejected");
            float[] camera = { 0.02f,0,0,0, 0,0,0.02f,0, 0,0,1,0, 0,0,0,1 };
            RectangleF bounds;
            Check(Projection.Bounds(camera,0,0,0,1920,1080,out bounds) && bounds.Width > 0 && bounds.Height > 0, "visible 3D bounds");
            Check(!Projection.Bounds(camera,1000,0,0,1920,1080,out bounds), "off-screen bounds rejected");
            camera[15] = -1;
            Check(!Projection.Bounds(camera,0,0,0,1920,1080,out bounds), "behind-camera bounds rejected");
            camera[13] = 1; camera[15] = 0;
            Check(Projection.Bounds(camera,0,0,0,1920,1080,out bounds), "near-plane intersection retained");
            Check(bounds.Left >= 0 && bounds.Top >= 0 && bounds.Right < 1920 && bounds.Bottom < 1080, "bounds clipped to viewport");
            IntPtr allocation = Marshal.AllocHGlobal(16);
            try
            {
                Marshal.WriteInt32(allocation, 1234567);
                using (var memory = new Memory(Process.GetCurrentProcess().Id))
                {
                    int value; byte[] bytes;
                    Check(memory.Int(allocation.ToInt64(), out value) && value == 1234567, "read own process");
                    Check(!memory.Bytes(1,4,out bytes), "invalid address rejected");
                    memory.Dispose(); Check(!memory.Bytes(allocation.ToInt64(),4,out bytes), "disposed handle rejected");
                }
            }
            finally { Marshal.FreeHGlobal(allocation); }
            TestPlayerFrames();
            TestMotionFilter();
            Console.WriteLine("PASS: projection and process-reader self-tests. CS2 compatibility was NOT tested.");
        }
        static void TestMotionFilter()
        {
            var filter = new MotionFilter();
            float x=0,y=0,z=0; filter.Update(1,10,0,ref x,ref y,ref z);
            x=10; filter.Update(1,10,0.02,ref x,ref y,ref z);
            Check(x > 0 && x < 10, "motion is smoothed without overshoot");
            float singleStep=x;
            filter.Clear(); x=0; filter.Update(1,10,0,ref x,ref y,ref z);
            for (int i=1;i<=4;i++) { x=10; filter.Update(1,10,i*0.005,ref x,ref y,ref z); }
            Check(Math.Abs(x-singleStep) < 0.0001, "smoothing independent of sample rate for a stationary target");
            x=200; filter.Update(1,10,0.03,ref x,ref y,ref z);
            Check(x == 200, "teleport snaps without dragging the box");
            x=205; filter.Update(1,11,0.04,ref x,ref y,ref z);
            Check(x == 205, "new player handle resets history");
            x=210; filter.Update(1,11,0.25,ref x,ref y,ref z);
            Check(x == 210, "sampling gap resets history");
            filter.KeepOnly(new HashSet<long>()); x=220; filter.Update(1,11,0.26,ref x,ref y,ref z);
            Check(x == 220, "missing player history removed");
            Console.WriteLine("PASS: smoothing, sample-rate consistency, teleport/respawn/gap resets, stale-history removal.");
        }
        static void TestPlayerFrames()
        {
            // Synthetic entity graph in our own process: one ally and one opponent.
            IntPtr allocation = Marshal.AllocHGlobal(0x20000);
            try
            {
                Marshal.Copy(new byte[0x20000],0,allocation,0x20000);
                long root = allocation.ToInt64(), list = root+0x1000, chunk = root+0x2000;
                long controller = root+0x4000, pawn = root+0x5000, local = root+0x6000;
                var data = new Offsets { EntityList=0x100, LocalPawn=0x108, LocalController=0x110, ViewMatrix=0x200,
                    Health=0x20, Team=0x24, PawnHandle=0x28, SceneNode=0x30, Origin=0x40, PlayerOrigin=0x60 };
                Marshal.WriteInt64(new IntPtr(root+data.EntityList),list);
                Marshal.WriteInt64(new IntPtr(root+data.LocalPawn),local);
                Marshal.WriteInt64(new IntPtr(list+0x10),chunk);
                Marshal.WriteByte(new IntPtr(local+data.Team),2);
                float[] camera = { 0.02f,0,0,0, 0,0,0.02f,0, 0,0,1,0, 0,0,0,1 };
                byte[] matrix = new byte[64]; Buffer.BlockCopy(camera,0,matrix,0,64);
                Marshal.Copy(matrix,0,new IntPtr(root+data.ViewMatrix),64);
                for (int i=0; i<2; i++)
                {
                    long c = controller+0x100*i, p = pawn+0x100*i;
                    Marshal.WriteInt64(new IntPtr(chunk+data.EntityStride*(i+1)),c);
                    Marshal.WriteInt32(new IntPtr(c+data.PawnHandle),100+i);
                    Marshal.WriteInt64(new IntPtr(chunk+data.EntityStride*(100+i)),p);
                    Marshal.WriteInt32(new IntPtr(p+data.Health),100);
                    Marshal.WriteByte(new IntPtr(p+data.Team),(byte)(i+2));
                }
                using (var process = Process.GetCurrentProcess())
                using (var reader = new Memory(process.Id))
                using (var overlay = new Overlay(process,reader,data,root))
                {
                    Box[] frame = overlay.CaptureFrame(1920,1080);
                    Check(frame.Length == 2 && frame[0].Teammate && !frame[1].Teammate, "ally and opponent both rendered");
                    long enemy = pawn+0x100, node = root+0x8000;
                    Marshal.Copy(BitConverter.GetBytes(float.NaN),0,new IntPtr(enemy+data.PlayerOrigin),4);
                    Marshal.WriteInt64(new IntPtr(enemy+data.SceneNode),node);
                    Check(overlay.CaptureFrame(1920,1080).Length == 2, "scene-node fallback after invalid player origin");
                    Marshal.WriteInt32(new IntPtr(pawn+data.Health),0);
                    Check(overlay.CaptureFrame(1920,1080).Length == 1, "dead player excluded");
                    Marshal.WriteInt64(new IntPtr(root+data.LocalPawn),0);
                    Check(overlay.CaptureFrame(1920,1080).Length == 1, "missing local pawn does not hide others");
                }
            }
            finally { Marshal.FreeHGlobal(allocation); }
            Console.WriteLine("PASS: ally/opponent frames, coordinate fallback, dead-player exclusion, missing local pawn (synthetic memory).");
        }
        [STAThread] static int Main(string[] args)
        {
            try
            {
                if (args.Length == 1 && args[0] == "--self-test") { SelfTest(); return 0; }
                Console.WriteLine("CS2 ESP v0.5 - ALL players. Not tested in CS2. No VAC protection. Use may cause an account ban.");
                Console.WriteLine("Borderless/windowed mode required. F8: toggle; End: close.");
                Process[] games = Process.GetProcessesByName("cs2");
                if (games.Length == 0) throw new InvalidOperationException("CS2 is not running. Start a local bot practice first, then launch this program again.");
                if (games.Length != 1) { foreach (var item in games) item.Dispose(); throw new InvalidOperationException("Multiple CS2 processes found; close extra instances."); }
                using (var game = games[0])
                {
                    long client = 0;
                    foreach (ProcessModule module in game.Modules)
                        if (string.Equals(module.ModuleName, "client.dll", StringComparison.OrdinalIgnoreCase)) { client = module.BaseAddress.ToInt64(); break; }
                    if (client == 0) throw new InvalidOperationException("client.dll is not loaded. Wait until CS2 has finished starting.");
                    Offsets data = Offsets.Load();
                    using (var memory = new Memory(game.Id))
                    {
                        Native.SetProcessDPIAware(); Application.EnableVisualStyles(); Application.SetCompatibleTextRenderingDefault(false);
                        using (var resolution = new TimerResolution())
                        using (var overlay = new Overlay(game, memory, data, client)) Application.Run(overlay);
                    }
                }
                return 0;
            }
            catch (Exception error)
            {
                Console.Error.WriteLine(error.Message);
                if (args.Length == 0) { Console.WriteLine("Press Enter to close."); Console.ReadLine(); }
                return 1;
            }
        }
    }
}
