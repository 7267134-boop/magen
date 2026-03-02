using Magen.CoreService;
using Magen.CoreService.Wfp;
using Magen.CoreService.Network;

var builder = Host.CreateApplicationBuilder(args);

builder.Services.AddWindowsService(options =>
{
    options.ServiceName = "MagenCore";
});

builder.Services.AddSingleton<WfpManager>();

// Phase 2: WinDivert Networking
builder.Services.AddSingleton<ProcessCorrelationTable>();
builder.Services.AddSingleton<ContextInterceptor>();
builder.Services.AddSingleton<NetworkInterceptor>();
builder.Services.AddSingleton<WinDivertManager>();

// Phase 4: System Layer Analytics
builder.Services.AddSingleton<Magen.CoreService.SystemLayer.ProcessAnalyzer>();

// Phase 5: Survivability & SDDL (from Magen.Shared)
builder.Services.AddSingleton<Magen.Shared.SystemLayer.SecurityDescriptorHelper>();
builder.Services.AddSingleton<Magen.CoreService.SystemLayer.HeartbeatEmitter>();
builder.Services.AddSingleton(provider => 
{
    var logger = provider.GetRequiredService<ILogger<Magen.Shared.SystemLayer.WmiProcessMonitor>>();
    // The Core Service monitors the Watchdog
    return new Magen.Shared.SystemLayer.WmiProcessMonitor(logger, "MagenWatchdog.exe", "MagenWatchdog");
});

// Phase 6: IPC Command Listener (external commands, password-protected uninstall)
builder.Services.AddSingleton<Magen.CoreService.SystemLayer.IpcCommandListener>();

// --- PIPELINE ARCHITECTURE (Phase 8) ---
builder.Services.AddMemoryCache();
builder.Services.AddSingleton<Magen.CoreService.Pipeline.Models.FilteringThresholds>();
builder.Services.AddSingleton<Magen.CoreService.Pipeline.ITtlCacheManager, Magen.CoreService.Pipeline.PipelineCache>();
builder.Services.AddSingleton<Magen.CoreService.Pipeline.IStatisticalDecisionEngine, Magen.CoreService.Pipeline.StatisticalDecisionEngine>();
builder.Services.AddSingleton<Magen.CoreService.Pipeline.IPipelineOrchestrator, Magen.CoreService.Pipeline.PipelineManager>();
// Note: IFilteringStage implementations (DNS, HIL, AI) will be registered here
// when those modules are developed. PipelineManager accepts IEnumerable<IFilteringStage>.

// Phase 3: Transparent Proxy
builder.Services.AddSingleton<ProxyManager>();

// Phase 7: DNS Sinkhole Proxy
builder.Services.AddSingleton<DnsProxyManager>();

builder.Services.AddHostedService<Worker>();

var host = builder.Build();
host.Run();
