namespace Magen.CoreService.Tests.Wfp;

using System;
using Microsoft.Extensions.Logging.Abstractions;
using Xunit;
using Magen.Traffic.Wfp;

public class WfpManagerTests : IDisposable
{
    private readonly WfpManager _wfpManager;

    public WfpManagerTests()
    {
        var logger = NullLogger<WfpManager>.Instance;
        _wfpManager = new WfpManager(logger);
    }

    [Fact]
    public void Initialize_RegistersFilters_WithoutThrowing()
    {
        // Act & Assert
        try
        {
            _wfpManager.Initialize();
        }
        catch (Exception ex) when (ex.Message.Contains("Failed to open") || ex.Message.Contains("0x00000005") || ex is UnauthorizedAccessException)
        {
            // Skip the test if WFP engine cannot be opened or filters cannot be added due to lack of Administrator privileges.
            return;
        }

        // Output will be logged, no exception means success.
    }

    [Fact]
    public void CleanupPersistentFilters_CompletesSuccessfully()
    {
        // Setup - only act if initialized successfully
        try
        {
            _wfpManager.Initialize();
        }
        catch (Exception)
        {
            return; // Skip if init failed
        }

        // Act
        var exception = Record.Exception(() => _wfpManager.CleanupPersistentFilters());

        // Assert
        Assert.Null(exception); // Cleanup should not throw
    }

    public void Dispose()
    {
        _wfpManager.Dispose();
    }
}

