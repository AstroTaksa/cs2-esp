using System;
using System.IO;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;

static class Inspect
{
    static void Require(bool good,string message) { if (!good) throw new InvalidDataException(message); }
    static int Rva(byte[] b,int sections,int count,uint rva)
    {
        for(int i=0;i<count;i++)
        {
            int s=sections+40*i; uint start=BitConverter.ToUInt32(b,s+12),size=BitConverter.ToUInt32(b,s+16),raw=BitConverter.ToUInt32(b,s+20);
            if(rva>=start && (ulong)rva<(ulong)start+size) { ulong pos=(ulong)raw+rva-start; Require(pos<(ulong)b.Length,"RVA outside PE"); return (int)pos; }
        }
        throw new InvalidDataException("Invalid PE RVA");
    }
    static void CheckPe(byte[] b)
    {
        Require(b.Length>=256 && BitConverter.ToUInt16(b,0)==0x5a4d,"Missing MZ");
        int pe=checked((int)BitConverter.ToUInt32(b,0x3c));
        Require(pe>=64 && pe<=b.Length-264 && BitConverter.ToUInt32(b,pe)==0x4550,"Invalid PE header");
        Require(BitConverter.ToUInt16(b,pe+4)==0x8664,"Expected AMD64");
        int op=pe+24,sz=BitConverter.ToUInt16(b,pe+20),n=BitConverter.ToUInt16(b,pe+6),table=op+sz;
        Require(sz>=240 && n>=1 && n<=32 && table+40L*n<=b.Length && BitConverter.ToUInt16(b,op)==0x20b,"Expected PE32+");
        for(int i=0;i<n;i++) { int s=table+i*40; Require((ulong)BitConverter.ToUInt32(b,s+20)+BitConverter.ToUInt32(b,s+16)<=(ulong)b.Length,"Truncated section"); }
        Require(BitConverter.ToUInt32(b,op+108)>=15,"Missing CLR directory");
        int clr=Rva(b,table,n,BitConverter.ToUInt32(b,op+112+14*8));
        Require(clr<=b.Length-72 && BitConverter.ToUInt32(b,clr)>=72,"Invalid CLR header");
        uint flags=BitConverter.ToUInt32(b,clr+16); Require((flags&1)!=0 && (flags&2)==0,"Expected IL-only x64");
        int meta=Rva(b,table,n,BitConverter.ToUInt32(b,clr+8)); Require(meta<=b.Length-4 && BitConverter.ToUInt32(b,meta)==0x424a5342,"Invalid CLR metadata");
        uint importRva=BitConverter.ToUInt32(b,op+120);
        int imports=importRva==0 ? b.Length : Rva(b,table,n,importRva),importCount=0;
        while(imports<=b.Length-20 && BitConverter.ToUInt32(b,imports+12)!=0)
        {
            Require(++importCount<=16,"Too many PE imports"); int at=Rva(b,table,n,BitConverter.ToUInt32(b,imports+12)),end=at;
            while(end<b.Length && end-at<256 && b[end]!=0) end++;
            Require(end<b.Length && end-at<256,"Invalid import name"); string dll=Encoding.ASCII.GetString(b,at,end-at);
            Require(dll.Equals("mscoree.dll",StringComparison.OrdinalIgnoreCase),"Unexpected PE import: "+dll);
            Console.WriteLine("PE import: "+dll); imports+=20;
        }
        Require(importCount==(importRva==0?0:1),"Unexpected CLR bootstrap imports");
        Console.WriteLine("Native PE import count: "+importCount+" (P/Invoke metadata checked separately)");
        Console.WriteLine("PASS: MZ/PE32+/AMD64/CLR/metadata/PE imports");
    }
    static byte[] Normalize(byte[] input, out Assembly assembly)
    {
        byte[] bytes = (byte[])input.Clone();
        assembly = Assembly.ReflectionOnlyLoad(input);
        byte[] guid = assembly.ManifestModule.ModuleVersionId.ToByteArray();
        int found = -1, matches = 0;
        for (int i=0;i<=bytes.Length-guid.Length;i++)
        {
            bool same = true;
            for (int j=0;j<guid.Length;j++) if (bytes[i+j] != guid[j]) { same=false; break; }
            if (same) { found=i; matches++; }
        }
        if (matches != 1) throw new Exception("MVID must occur exactly once; found " + matches);
        Array.Clear(bytes,found,16);
        // The legacy C# compiler also gives its static-array helper type a fresh GUID.
        foreach (Type type in assembly.GetTypes())
        {
            const string prefix = "<PrivateImplementationDetails>";
            if (!type.Name.StartsWith(prefix,StringComparison.Ordinal)) continue;
            string suffix = type.Name.Substring(prefix.Length); Guid helperGuid;
            if (!Guid.TryParse(suffix,out helperGuid)) throw new Exception("Unexpected compiler helper name");
            bool generated = false;
            foreach (var attribute in CustomAttributeData.GetCustomAttributes(type))
                if (attribute.Constructor.DeclaringType.FullName == "System.Runtime.CompilerServices.CompilerGeneratedAttribute") generated=true;
            if (!generated) throw new Exception("Helper lacks compiler-generated attribute");
            byte[] pattern = Encoding.ASCII.GetBytes(type.Name); int helperMatches=0;
            for (int i=0;i<=bytes.Length-pattern.Length;i++)
            {
                bool equal=true;
                for (int j=0;j<pattern.Length;j++) if (bytes[i+j] != pattern[j]) { equal=false; break; }
                if (equal) { Array.Clear(bytes,i+prefix.Length+1,36); helperMatches++; }
            }
            if (helperMatches != 1) throw new Exception("Compiler helper name must occur once");
        }
        int pe = BitConverter.ToInt32(bytes,0x3c);
        if (BitConverter.ToUInt32(bytes,pe) != 0x4550) throw new Exception("Bad PE signature");
        Array.Clear(bytes,pe+8,4); // COFF build timestamp only.
        return bytes;
    }
    static string Hash(byte[] bytes)
    {
        using (var hash = SHA256.Create()) return BitConverter.ToString(hash.ComputeHash(bytes)).Replace("-","");
    }
    static int Main(string[] args)
    {
        try
        {
        AppDomain.CurrentDomain.ReflectionOnlyAssemblyResolve += (sender, eventArgs) => Assembly.ReflectionOnlyLoad(eventArgs.Name);
        Assembly original;
        byte[] raw = File.ReadAllBytes(args[0]);
        CheckPe(raw);
        byte[] a = Normalize(raw,out original);
        Require(original.GetName().Name=="CS2-ESP" && original.GetName().Version==new Version(0,5,0,0),"Wrong assembly identity/version");
        bool system32=false;
        foreach(var attr in CustomAttributeData.GetCustomAttributes(original))
            if(attr.Constructor.DeclaringType.FullName==typeof(DefaultDllImportSearchPathsAttribute).FullName)
                system32=Convert.ToInt32(attr.ConstructorArguments[0].Value)==2048;
        Require(system32,"System32-only P/Invoke policy missing");
        Console.WriteLine("Original SHA256: " + Hash(raw));
        Console.WriteLine("Original bytes: " + raw.Length);
        Console.WriteLine("Normalized original SHA256: " + Hash(a));
        File.WriteAllBytes(args[1],a);
        Console.WriteLine("Framework references:");
        foreach (var reference in original.GetReferencedAssemblies())
        {
            string token=BitConverter.ToString(reference.GetPublicKeyToken()).Replace("-","").ToLowerInvariant();
            string expected=reference.Name=="System.Drawing" ? "b03f5f7f11d50a3a" : reference.Name=="System.Web.Extensions" ? "31bf3856ad364e35" : "b77a5c561934e089";
            Require(Array.IndexOf(new[]{"mscorlib","System","System.Core","System.Windows.Forms","System.Drawing","System.Web.Extensions"},reference.Name)>=0
                && token==expected && reference.Version==new Version(4,0,0,0),"Unexpected dependency");
            Console.WriteLine("  "+reference.FullName);
        }
        Require(original.GetManifestResourceNames().Length==0,"Unexpected managed embedded resources");
        Console.WriteLine("Managed resources: " + original.GetManifestResourceNames().Length);
        Console.WriteLine("P/Invoke declarations:");
        int nativeCount=0;
        foreach (var type in original.GetTypes())
            foreach (var method in type.GetMethods(BindingFlags.Static | BindingFlags.Instance | BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.DeclaredOnly))
                foreach (var attribute in CustomAttributeData.GetCustomAttributes(method))
                {
                    Require(attribute.Constructor.DeclaringType.FullName!=typeof(DefaultDllImportSearchPathsAttribute).FullName,"Unexpected native search override");
                    if (attribute.Constructor.DeclaringType.FullName == typeof(DllImportAttribute).FullName)
                    {
                        string name=method.Name,dll=(string)attribute.ConstructorArguments[0].Value;
                        string expected=Array.IndexOf(new[]{"OpenProcess","ReadProcessMemory","CloseHandle"},name)>=0 ? "kernel32.dll" :
                            Array.IndexOf(new[]{"GetClientRect","ClientToScreen","GetForegroundWindow","GetAsyncKeyState","SetProcessDPIAware","SetWindowPos"},name)>=0 ? "user32.dll" :
                            Array.IndexOf(new[]{"timeBeginPeriod","timeEndPeriod"},name)>=0 ? "winmm.dll" : "";
                        Require(type.FullName=="Cs2Esp.Native" && dll==expected,"Unexpected native import");
                        foreach(var named in attribute.NamedArguments) if(named.MemberName=="EntryPoint") Require((string)named.TypedValue.Value==name,"Unexpected native entry point");
                        nativeCount++;
                        Console.WriteLine("  " + type.FullName + "." + method.Name + " -> " + attribute.ConstructorArguments[0].Value);
                    }
                }
        Require(nativeCount==11,"Unexpected native import count");
        Console.WriteLine("PASS: framework references, native imports, System32-only policy, version 0.5.0.0");
        Console.WriteLine("Target assembly was loaded for reflection only; its code was not executed.");
        return 0;
        }
        catch(Exception error) { Console.Error.WriteLine("FAIL: "+error.Message); return 1; }
    }
}
