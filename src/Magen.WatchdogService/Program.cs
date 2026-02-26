using Magen.WatchdogService;

var builder = Host.CreateApplicationBuilder(args);

builder.Services.AddWindowsService(options =>
{
    options.ServiceName = "MagenWatchdog";
});

builder.Services.AddHostedService<Worker>();

var host = builder.Build();
host.Run();
