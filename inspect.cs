using System;
using System.Reflection;
using WinDivertSharp;

class Program {
    static void Main() {
        var t = typeof(WinDivert);
        foreach(var m in t.GetMethods()) {
            if (m.Name.Contains("CalcChecksums") || m.Name.Contains("Recv") || m.Name.Contains("Send")) {
                Console.WriteLine(m);
            }
        }
        var ipv4 = typeof(WinDivertIPv4Header);
        Console.WriteLine("IPv4Header fields:");
        foreach(var f in ipv4.GetFields()) Console.WriteLine(f);
        foreach(var p in ipv4.GetProperties()) Console.WriteLine(p);
    }
}
