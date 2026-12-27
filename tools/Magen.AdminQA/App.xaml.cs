namespace Magen.AdminQA;

using System.Diagnostics;
using System.Windows;
using System.Windows.Threading;

public partial class App : Application
{
    // SCR-20261222-09 (HIGH-85): Global UI-thread safety net so transient WPF/COM/HTTP faults never crash Magen.AdminQA.
    protected override void OnStartup(StartupEventArgs e)
    {
        DispatcherUnhandledException += OnDispatcherUnhandledException;
        base.OnStartup(e);
    }

    private static void OnDispatcherUnhandledException(object sender, DispatcherUnhandledExceptionEventArgs e)
    {
        Debug.WriteLine($"[Magen.AdminQA] Unhandled UI exception intercepted: {e.Exception}");
        e.Handled = true;
    }
}
