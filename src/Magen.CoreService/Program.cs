using Magen.CoreService;
using Magen.Inspection;
using Magen.Traffic;
using Magen.Shared.Traffic;

var builder = Host.CreateApplicationBuilder(args);

builder.Services.AddWindowsService(options =>
{
    options.ServiceName = "MagenCore";
});

// ── Domain Modules ────────────────────────────────────────────────────
builder.Services.AddInspectionModule();
builder.Services.AddTrafficModule();

// ── Host-Level Services (SystemLayer + IPC) ───────────────────────────
builder.Services.AddSingleton<Magen.CoreService.SystemLayer.ProcessAnalyzer>();
builder.Services.AddSingleton<IProcessAnalyzer>(sp => sp.GetRequiredService<Magen.CoreService.SystemLayer.ProcessAnalyzer>());
builder.Services.AddSingleton<Magen.Shared.SystemLayer.SecurityDescriptorHelper>();
builder.Services.AddSingleton<Magen.CoreService.SystemLayer.HeartbeatEmitter>();
builder.Services.AddSingleton(provider => 
{
    var logger = provider.GetRequiredService<ILogger<Magen.Shared.SystemLayer.WmiProcessMonitor>>();
    return new Magen.Shared.SystemLayer.WmiProcessMonitor(logger, "MagenWatchdog.exe", "MagenWatchdog");
});
builder.Services.AddSingleton<Magen.CoreService.SystemLayer.IpcCommandListener>();

// ── Link Database (stub — swap for real DB in production) ─────────────


builder.Services.AddHostedService<Worker>();

var host = builder.Build();
host.Run();
