using System;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Reflection;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Threading;

namespace Cs2Esp
{
    // Separate test executable. Loopback listeners and certificates exist only in this test harness.
    static class SecurityTests
    {
        static int passed;
        static void Check(bool value,string name) { if(!value) throw new Exception("FAIL: "+name); passed++; Console.WriteLine("PASS: "+name); }
        static void Reject(Action action,string name)
        {
            try { action(); } catch(Exception error)
            {
                if(error is InvalidDataException || error is ArgumentException || error is IOException || error is WebException || error is TimeoutException)
                { passed++; Console.WriteLine("PASS: "+name+" ["+error.GetType().Name+"]"); return; }
                throw;
            }
            throw new Exception("FAIL: accepted invalid input: "+name);
        }
        static T ExpectException<T>(Action action,string name) where T:Exception
        {
            try { action(); }
            catch(T error) { passed++; Console.WriteLine("PASS: "+name+" [required "+typeof(T).Name+"]"); return error; }
            catch(Exception error) { throw new Exception("FAIL: "+name+" expected "+typeof(T).Name+", received "+error.GetType().Name,error); }
            throw new Exception("FAIL: "+name+" did not raise "+typeof(T).Name);
        }
        sealed class Server : IDisposable
        {
            readonly TcpListener listener; readonly Thread worker; TcpClient accepted;
            public readonly int Port;
            Exception unexpected;
            public Server(Action<NetworkStream> action)
            {
                listener=new TcpListener(IPAddress.Loopback,0); listener.Start(); Port=((IPEndPoint)listener.LocalEndpoint).Port;
                worker=new Thread(delegate() {
                    try { using(var client=listener.AcceptTcpClient()) { accepted=client; client.ReceiveTimeout=2000; client.SendTimeout=2000; using(var stream=client.GetStream()) action(stream); } }
                    catch(IOException) {} catch(SocketException) {} catch(AuthenticationException) {} catch(ObjectDisposedException) {}
                    catch(Exception error) { unexpected=error; }
                });
                worker.IsBackground=true; worker.Start();
            }
            public HttpWebRequest Request(bool tls)
            {
                var request=(HttpWebRequest)WebRequest.Create((tls?"https":"http")+"://localhost:"+Port+"/test");
                request.Proxy=null; request.AllowAutoRedirect=false; request.AutomaticDecompression=DecompressionMethods.None;
                request.Timeout=2000; request.ReadWriteTimeout=2000; request.ServerCertificateValidationCallback=DataClient.ValidCertificate;
                return request;
            }
            public void Dispose() { listener.Stop(); if(accepted!=null) accepted.Close(); if(!worker.Join(2500)) throw new Exception("Test server did not stop"); if(unexpected!=null) throw new Exception("Test server failed",unexpected); }
        }
        static void Send(Stream stream,string text) { byte[] bytes=Encoding.ASCII.GetBytes(text); stream.Write(bytes,0,bytes.Length); stream.Flush(); }
        static void DrainRequest(Stream stream)
        {
            int matched=0; byte[] end={13,10,13,10};
            for(int i=0;i<16384 && matched<4;i++) { int value=stream.ReadByte(); if(value<0) return; matched=value==end[matched]?matched+1:(value==13?1:0); }
        }
        static void TestDllSearch()
        {
            string dir=AppDomain.CurrentDomain.BaseDirectory, path=Path.Combine(dir,"winmm.dll");
            if(File.Exists(path)) throw new Exception("Refusing to overwrite an existing DLL fixture");
            bool alreadyLoaded=false;
            using(var process=Process.GetCurrentProcess()) foreach(ProcessModule module in process.Modules)
                if(module.ModuleName.Equals("winmm.dll",StringComparison.OrdinalIgnoreCase)) alreadyLoaded=true;
            File.WriteAllText(path,"Deliberately invalid, non-executable DLL search test fixture.");
            try
            {
                uint result=Native.timeBeginPeriod(1); try { Check(result==0,"winmm call succeeds despite invalid neighboring DLL"); }
                finally { if(result==0) Native.timeEndPeriod(1); }
                string actual=null;
                using(var process=Process.GetCurrentProcess()) foreach(ProcessModule module in process.Modules)
                    if(module.ModuleName.Equals("winmm.dll",StringComparison.OrdinalIgnoreCase)) actual=module.FileName;
                Check(actual!=null && string.Equals(Path.GetFullPath(actual),Path.Combine(Environment.SystemDirectory,"winmm.dll"),StringComparison.OrdinalIgnoreCase),"winmm is loaded from System32");
                Console.WriteLine("DLL was loaded before fixture: "+alreadyLoaded);
                if(alreadyLoaded) Console.WriteLine("LIMITATION: loaded-module reuse prevents proving the full search path on this run.");
            }
            finally { File.Delete(path); }
        }
        static void TestFiles(string package,string temp)
        {
            string globalsPath=Path.Combine(package,"offsets.json"),schemaPath=Path.Combine(package,"client_dll.json");
            byte[] globals=SafeData.ReadFile(globalsPath,SafeData.MaxJsonBytes),schema=SafeData.ReadFile(schemaPath,SafeData.MaxJsonBytes);
            string g=SafeData.VerifyJson(globals,"offsets.json"),s=SafeData.VerifyJson(schema,"client_dll.json");
            Check(Offsets.Parse(g,s).EntityList>0,"pinned JSON pair and schema accepted");
            byte[] tampered=(byte[])globals.Clone(); tampered[0]^=1;
            Reject(()=>SafeData.VerifyJson(tampered,"offsets.json"),"tampered JSON SHA-256 rejected");
            Reject(()=>SafeData.Decode(new byte[]{0xc3,0x28}),"invalid UTF-8 rejected");
            Reject(()=>Offsets.Parse("{",s),"malformed JSON rejected");
            Reject(()=>Offsets.Parse("{}",s),"missing schema keys rejected");
            Reject(()=>Offsets.Parse(g.Replace("\"dwEntityList\": "+Offsets.Parse(g,s).EntityList,"\"dwEntityList\": true"),s),"boolean offset rejected");
            string invalid=g.Replace("\"dwEntityList\": "+Offsets.Parse(g,s).EntityList,"\"dwEntityList\": 1.5");
            Check(invalid!=g,"numeric-type test fixture actually changes JSON"); Reject(()=>Offsets.Parse(invalid,s),"fractional offset rejected");
            byte[] exact=new byte[SafeData.MaxJsonBytes];
            using(var stream=new MemoryStream(exact)) Check(SafeData.ReadBounded(stream,SafeData.MaxJsonBytes,null).Length==exact.Length,"exact 1 MiB stream accepted");
            using(var stream=new MemoryStream(new byte[SafeData.MaxJsonBytes+1])) Reject(()=>SafeData.ReadBounded(stream,SafeData.MaxJsonBytes,null),"1 MiB plus one stream rejected");
            SafeData.CheckJsonText(new string(' ',SafeData.MaxJsonBytes)); Check(true,"exact 1 MiB UTF-8 text limit accepted");
            Reject(()=>SafeData.CheckJsonText(new string(' ',SafeData.MaxJsonBytes+1)),"text length limit enforced");
            Reject(()=>SafeData.CheckJsonText(new string('\u044f',SafeData.MaxJsonBytes/2+1)),"multibyte UTF-8 cannot bypass byte limit");
            string large=Path.Combine(temp,"large.json"); using(var file=File.Create(large)) file.SetLength(SafeData.MaxJsonBytes+1);
            Reject(()=>SafeData.ReadFile(large,SafeData.MaxJsonBytes),"oversized file rejected before buffering");
            Reject(()=>SafeData.ReadFile(Path.Combine(temp,"missing.json"),SafeData.MaxJsonBytes),"missing JSON file handled");
            File.WriteAllBytes(Path.Combine(temp,"offsets.json"),globals);
            Reject(()=>Offsets.LoadFromDirectory(temp),"incomplete local JSON pair rejected");
            File.WriteAllBytes(Path.Combine(temp,"client_dll.json"),schema);
            Check(Offsets.LoadFromDirectory(temp).EntityList>0,"local verified pair loads without network");
            File.WriteAllBytes(Path.Combine(temp,"offsets.json"),tampered);
            Reject(()=>Offsets.LoadFromDirectory(temp),"corrupt local JSON handled without fallback to untrusted data");
            File.WriteAllBytes(Path.Combine(temp,"offsets.json"),globals);
            string stride=Path.Combine(temp,"entity-stride.txt");
            Check(SafeData.ReadStride(stride)==112,"missing stride defaults to 112");
            foreach(string valid in new[]{"112","120"," 112\r\n"}) { File.WriteAllText(stride,valid); Check(SafeData.ReadStride(stride)==int.Parse(valid.Trim()),"valid stride "+valid.Trim()); }
            foreach(string bad in new[]{"","0","-112","121","99999999999999999999999","112x","../120","120.0"})
            { File.WriteAllText(stride,bad); Check(SafeData.ReadStride(stride)==112,"invalid stride safely defaults: "+(bad.Length==0?"empty":bad)); }
            File.WriteAllText(stride,new string('1',65)); Check(SafeData.ReadStride(stride)==112,"oversized stride safely defaults");
            File.WriteAllBytes(stride,new byte[]{0xff}); Check(SafeData.ReadStride(stride)==112,"invalid UTF-8 stride safely defaults");
            using(var process=Process.GetCurrentProcess()) using(var memory=new Memory(process.Id))
            {
                byte[] result;
                Check(!memory.Bytes(0x10000,-1,out result) && result.Length==0,"negative memory count rejected before allocation");
                Check(!memory.Bytes(0x10000,0,out result),"zero memory count rejected");
                Check(!memory.Bytes(0x10000,4097,out result) && result.Length==0,"oversized memory count rejected before allocation");
                Check(!memory.Bytes(0x00007fffffffffff,8,out result),"memory range crossing maximum rejected");
            }
        }
        static void TestNetwork()
        {
            using(var server=new Server(stream=> { DrainRequest(stream); Send(stream,"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}"); }))
                Check(DataClient.Receive(server.Request(false),SafeData.MaxJsonBytes,1500).Length==2,"real HTTP bounded successful response");
            using(var server=new Server(stream=> { DrainRequest(stream); Send(stream,"HTTP/1.1 200 OK\r\nContent-Length: 1048577\r\nConnection: close\r\n\r\n"); }))
                Reject(()=>DataClient.Receive(server.Request(false),SafeData.MaxJsonBytes,1500),"oversized Content-Length rejected");
            using(var server=new Server(stream=> {
                DrainRequest(stream); Send(stream,"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n");
                byte[] block=new byte[8192];
                for(int i=0;i<129;i++) { Send(stream,"2000\r\n"); stream.Write(block,0,block.Length); Send(stream,"\r\n"); }
                Send(stream,"0\r\n\r\n");
            })) Reject(()=>DataClient.Receive(server.Request(false),SafeData.MaxJsonBytes,1500),"oversized chunked response cannot bypass limit");
            using(var server=new Server(stream=> { DrainRequest(stream); Send(stream,"HTTP/1.1 302 Found\r\nLocation: https://example.invalid/blocked\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"); }))
                Reject(()=>DataClient.Receive(server.Request(false),SafeData.MaxJsonBytes,1500),"redirect rejected without following destination");
            using(var server=new Server(stream=> { DrainRequest(stream); Send(stream,"HTTP/1.1 500 Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"); }))
                Reject(()=>DataClient.Receive(server.Request(false),SafeData.MaxJsonBytes,1500),"HTTP server error handled");
            using(var server=new Server(stream=> { DrainRequest(stream); Send(stream,"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"); }))
                Reject(()=>DataClient.Receive(server.Request(false),SafeData.MaxJsonBytes,1500),"compressed response rejected");
            using(var server=new Server(stream=> { DrainRequest(stream); Thread.Sleep(700); }))
            {
                var watch=Stopwatch.StartNew(); ExpectException<TimeoutException>(()=>DataClient.Receive(server.Request(false),SafeData.MaxJsonBytes,200),"stalled headers timeout");
                Console.WriteLine("TIMING: stalled headers="+watch.ElapsedMilliseconds+" ms; deadline=200 ms");
                Check(watch.ElapsedMilliseconds<1000,"header timeout stays within tolerance");
            }
            using(var server=new Server(stream=> {
                DrainRequest(stream); Send(stream,"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n");
                for(int i=0;i<5;i++) { Send(stream,"1\r\na\r\n"); Thread.Sleep(30); }
                Send(stream,"0\r\n\r\n");
            }))
            {
                Check(DataClient.Receive(server.Request(false),SafeData.MaxJsonBytes,1000).Length==5,"valid completed chunked response succeeds before deadline");
            }
            using(var server=new Server(stream=> {
                DrainRequest(stream); Send(stream,"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n");
                // A valid response continues well beyond both deadline and allowed timing tolerance.
                // Without the overall cancellation it completes successfully, rather than producing a misleading EOF error.
                var transmission=Stopwatch.StartNew();
                while(transmission.ElapsedMilliseconds<2500) { Send(stream,"1\r\na\r\n"); Thread.Sleep(40); }
                Send(stream,"0\r\n\r\n");
            }))
            {
                var watch=Stopwatch.StartNew(); ExpectException<TimeoutException>(()=>DataClient.Receive(server.Request(false),SafeData.MaxJsonBytes,250),"slow trickle reaches overall deadline");
                Console.WriteLine("TIMING: slow trickle="+watch.ElapsedMilliseconds+" ms; deadline=250 ms; valid server response lasts >=2500 ms");
                Check(watch.ElapsedMilliseconds<1000,"overall deadline bounds total read time");
            }
            var reservation=new TcpListener(IPAddress.Loopback,0); reservation.Start(); int port=((IPEndPoint)reservation.LocalEndpoint).Port; reservation.Stop();
            var refused=(HttpWebRequest)WebRequest.Create("http://127.0.0.1:"+port+"/refused"); refused.Proxy=null;
            Reject(()=>DataClient.Receive(refused,SafeData.MaxJsonBytes,500),"connection refusal handled");
            Reject(()=>DataClient.CreatePinnedRequest("../other.json"),"filename traversal rejected before network");
            var pinned=DataClient.CreatePinnedRequest("offsets.json");
            // Exercise the callback actually attached by the production factory, not a separately installed test policy.
            RemoteCertificateValidationCallback productionPolicy=pinned.ServerCertificateValidationCallback;
            Check(productionPolicy!=null,"production request has a certificate-validation policy");
            Check(pinned.RequestUri.AbsoluteUri==SafeData.Root+"offsets.json" && pinned.RequestUri.Scheme=="https" && !pinned.AllowAutoRedirect,"production endpoint pinned and redirects disabled");
            Check(pinned.Credentials==null && !pinned.UseDefaultCredentials && pinned.Method=="GET","production sends no credentials or request body");
            Check(ServicePointManager.SecurityProtocol==SecurityProtocolType.Tls12 && ServicePointManager.CheckCertificateRevocationList,"TLS 1.2 and certificate revocation checks configured"); pinned.Abort();
            using(var rsa=RSA.Create())
            {
                rsa.KeySize=2048;
                var certRequest=new CertificateRequest("CN=localhost",rsa,HashAlgorithmName.SHA256,RSASignaturePadding.Pkcs1);
                using(var certificate=certRequest.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-1),DateTimeOffset.UtcNow.AddMinutes(10)))
                using(var serverCertificate=new X509Certificate2(certificate.Export(X509ContentType.Pfx),"",X509KeyStorageFlags.Exportable))
                {
                    Check(productionPolicy(pinned,certificate,null,SslPolicyErrors.None),"production request accepts clean OS certificate-validation result");
                    Check(!productionPolicy(pinned,certificate,null,SslPolicyErrors.RemoteCertificateNameMismatch),"production request rejects certificate hostname mismatch");
                    Check(!productionPolicy(pinned,certificate,null,SslPolicyErrors.RemoteCertificateChainErrors),"production request rejects certificate chain errors");
                    Check(!productionPolicy(pinned,null,null,SslPolicyErrors.None),"production request rejects absent certificate");
                    Check(!productionPolicy(pinned,null,null,SslPolicyErrors.RemoteCertificateNotAvailable),"production request rejects unavailable-certificate error");
                    using(var server=new Server(stream=> { using(var tls=new SslStream(stream,false)) { tls.AuthenticateAsServer(serverCertificate,false,SslProtocols.Tls12,false); DrainRequest(tls); Send(tls,"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}"); } }))
                    {
                        bool checkedCertificate=false; SslPolicyErrors observed=SslPolicyErrors.None;
                        var tlsRequest=server.Request(true);
                        tlsRequest.ServerCertificateValidationCallback=delegate(object sender,X509Certificate cert,X509Chain chain,SslPolicyErrors errors)
                        { checkedCertificate=true; observed=errors; return productionPolicy(sender,cert,chain,errors); };
                        var tlsError=ExpectException<WebException>(()=>DataClient.Receive(tlsRequest,SafeData.MaxJsonBytes,1500),"real TLS handshake with production policy rejects self-signed certificate");
                        Check(tlsError.Status==WebExceptionStatus.TrustFailure,"TLS failure is a certificate trust failure");
                        Check(checkedCertificate && (observed&SslPolicyErrors.RemoteCertificateChainErrors)!=0,"TLS rejection actually reached certificate-chain validation");
                    }
                }
            }
        }
        [STAThread] static int Main(string[] args)
        {
            string temp=Path.Combine(Path.GetTempPath(),"CS2-ESP-tests-"+Guid.NewGuid().ToString("N")); Directory.CreateDirectory(temp);
            try
            {
                if(args.Length<1) throw new ArgumentException("Package directory required");
                TestDllSearch(); TestFiles(args[0],temp); TestNetwork();
                if(args.Length==2 && args[1]=="--online")
                {
                    string empty=Path.Combine(temp,"download"); Directory.CreateDirectory(empty);
                    Check(Offsets.LoadFromDirectory(empty).EntityList>0,"real pinned HTTPS pair downloads, verifies SHA256 and parses when local files are absent");
                }
                else Console.WriteLine("SKIP: live upstream HTTPS test (run build.ps1 -OnlineTests)");
                Console.WriteLine("PASS: security checks completed: "+passed+". No live CS2 compatibility test."); return 0;
            }
            catch(Exception error) { Console.Error.WriteLine(error.ToString()); return 1; }
            finally
            {
                string full=Path.GetFullPath(temp),root=Path.GetFullPath(Path.GetTempPath()).TrimEnd(Path.DirectorySeparatorChar);
                if(Path.GetDirectoryName(full)!=root || !Path.GetFileName(full).StartsWith("CS2-ESP-tests-",StringComparison.Ordinal)) throw new Exception("Unsafe cleanup path");
                Directory.Delete(full,true);
            }
        }
    }
}
