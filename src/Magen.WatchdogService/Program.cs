using Magen.WatchdogService;
using Magen.Shared.SystemLayer;

var builder = Host.CreateApplicationBuilder(args);

builder.Services.AddWindowsService(options =>
{
    options.ServiceName = "MagenWatchdog";
});

// Register WmiProcessMonitor via DI — monitors the Core process for termination (Phase 5)
builder.Services.AddSingleton(sp =>
{
    var logger = sp.GetRequiredService<ILogger<WmiProcessMonitor>>();
    return new WmiProcessMonitor(logger, "MagenCore.exe", "MagenCore");
});

builder.Services.AddHostedService<Worker>();

var host = builder.Build();
host.Run();
